// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[path = "../../../../userspace/services/ext4d/src/service.rs"]
mod service;

use azos_abi::fs::OpenFlags;
use azos_abi::syscall_nr::{READDIR_NAME_BYTES, STATFS_BYTES, STAT_BYTES};

const READ: u32 = OpenFlags::READ.bits() as u32;
use azos_devif::fs::{
    DIR_BADGE, read_checked, DirCall, DirClient, DirIdl, Extent, NodeCall, NodeClient, NodeIdl, IS_DIR, NOT_FOUND, READ_MAX,
    READ_ONLY,
};
use azos_devif::outcome;
use azos_ext4_tests::{big, image, Mem, Spec, EXT4, JAIL_HELLO, SPECS};
use azos_idl::{MsgDesc, Result as IdlResult, Transport};
use service::{Host, Service, NODES};
use std::cell::RefCell;
use std::path::Path;

const BASE: azos_abi::cap::HandleWord = 1000;
const NAME: u64 = 0;
const OUT: u64 = 1024;
const DATA: u64 = 4096;

struct TestHost {
    region: Vec<u8>,
    revoked: Vec<azos_abi::cap::HandleWord>,
    /// Handle `BASE + i` carries `lent[i]`.
    lent: Vec<u32>,
    revoke_ok: bool,
    incarnation: u32,
}

impl TestHost {
    fn new(incarnation: u32) -> Self {
        TestHost { region: vec![0; 2 * 4096 + READ_MAX as usize], revoked: vec![], lent: vec![], revoke_ok: true, incarnation }
    }
}

impl Host for TestHost {
    fn region(&mut self) -> &mut [u8] {
        &mut self.region
    }
    fn derive(&mut self, badge: u32) -> Option<azos_abi::cap::HandleWord> {
        self.lent.push(badge);
        Some(BASE + self.lent.len() - 1)
    }
    fn revoke(&mut self, handle: azos_abi::cap::HandleWord) -> bool {
        self.revoked.push(handle);
        self.revoke_ok
    }
    fn incarnation(&mut self) -> u32 {
        self.incarnation
    }
    fn call_steps(&mut self) -> u32 {
        2000
    }
}

fn badge(s: &RefCell<Svc>, h: azos_abi::cap::HandleWord) -> u32 {
    s.borrow().host.lent[(h - BASE) as usize]
}

type Svc = Service<Mem, TestHost>;

struct Loop<'a>(&'a RefCell<Svc>, u32);

impl Transport for Loop<'_> {
    fn call(&self, msg: &mut MsgDesc) -> IdlResult {
        let req = *msg;
        let mut s = self.0.borrow_mut();
        s.badge = self.1;
        if (req.words[0] >> 32) as u32 == azos_devif::fs::DIR_ID {
            let _ = DirIdl::dispatch(&mut *s, &req, msg);
        } else {
            let _ = NodeIdl::dispatch(&mut *s, &req, msg);
        }
        Ok(())
    }
}

fn service_on(spec: &Spec, incarnation: u32) -> RefCell<Svc> {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("protocol");
    std::fs::create_dir_all(&dir).unwrap();
    let vol = azos_ext4::Volume::mount(Mem(image(&dir, spec))).unwrap();
    RefCell::new(Service::new(vol, TestHost::new(incarnation)))
}

fn service_as(incarnation: u32) -> RefCell<Svc> {
    service_on(&Spec { name: "proto-1k", block: 1024, inode: 256, features: EXT4, extended: "", mib: 8, htree: true }, incarnation)
}

fn service() -> RefCell<Svc> {
    service_as(1)
}

fn name(s: &RefCell<Svc>, n: &str) -> Extent {
    let r = &mut s.borrow_mut().host.region;
    r[..n.len()].copy_from_slice(n.as_bytes());
    r[n.len()] = 0;
    Extent { off: NAME, len: n.len() as u32 + 1 }
}

fn open(s: &RefCell<Svc>, path: &str) -> Result<azos_abi::cap::HandleWord, u32> {
    let n = name(s, path);
    let lent = outcome::served(DirClient::new(Loop(s, DIR_BADGE)).openat(n, READ, 0))?;
    Ok(lent.get().expect("a served open lends a node").raw())
}

fn read_file(s: &RefCell<Svc>, path: &str) -> Result<Vec<u8>, u32> {
    let h = open(s, path)?;
    let mut node = NodeClient::new(Loop(s, badge(s, h)));
    let mut out = Vec::new();
    loop {
        let n = read_checked(&mut node, Extent { off: DATA, len: READ_MAX })?;
        out.extend_from_slice(&s.borrow().host.region[DATA as usize..DATA as usize + n as usize]);
        if n < READ_MAX {
            return Ok(out);
        }
    }
}

#[test]
fn a_file_reads_whole_through_the_protocol() {
    let s = service();
    assert_eq!(read_file(&s, "hello.txt").unwrap(), b"hello ext4\n");
    assert_eq!(read_file(&s, "big.bin").unwrap(), big());
    assert_eq!(read_file(&s, "slow").unwrap(), b"slow target\n", "a symlink reads as what it names");
    assert_eq!(read_file(&s, "deep/a/b/c/leaf.txt").unwrap(), b"leaf\n");
    assert_eq!(read_file(&s, "empty.txt").unwrap(), b"");
}

#[test]
fn seek_moves_the_offset() {
    let s = service();
    let h = open(&s, "big.bin").unwrap();
    let mut node = NodeClient::new(Loop(&s, badge(&s, h)));
    assert_eq!(outcome::served(node.seek(5000, 0)), Ok(5000));
    assert_eq!(outcome::served(node.seek(-1000, 1)), Ok(4000));
    let n = read_checked(&mut node, Extent { off: DATA, len: 16 }).unwrap();
    assert_eq!(&s.borrow().host.region[DATA as usize..DATA as usize + n as usize], &big()[4000..4016]);
    let end = big().len() as u64;
    assert_eq!(outcome::served(node.seek(0, 2)), Ok(end));
    assert_eq!(outcome::served(node.seek(-1, 0)), Err(outcome::BAD_ARGUMENT));
    assert_eq!(outcome::served(node.seek(0, 9)), Err(outcome::BAD_ARGUMENT));
}

#[test]
fn stat_list_and_statfs_answer_the_records() {
    let s = service();
    let mut dir = DirClient::new(Loop(&s, DIR_BADGE));
    let out = Extent { off: OUT, len: STAT_BYTES as u32 };
    let n = name(&s, "big.bin");
    assert_eq!(outcome::served(dir.statat(n, 0, out)), Ok(()));
    let r: [u8; STAT_BYTES] = s.borrow().host.region[OUT as usize..OUT as usize + STAT_BYTES].try_into().unwrap();
    let st = azos_abi::fs::Stat::from_bytes(&r);
    assert_eq!(st.size, big().len() as u64);
    assert_eq!(st.kind, azos_abi::fs::NodeKind::File);
    assert_eq!(st.rights, azos_abi::cap::CapPerms::READ, "a read-only volume");

    let mut names = Vec::new();
    let out = Extent { off: OUT, len: READDIR_NAME_BYTES as u32 };
    for i in 0.. {
        let n = name(&s, "");
        let e = outcome::served(dir.readdir(n, 0, i, out)).unwrap();
        if !e.present {
            break;
        }
        let r = &s.borrow().host.region[OUT as usize..OUT as usize + READDIR_NAME_BYTES];
        let len = r.iter().position(|&c| c == 0).unwrap();
        names.push((String::from_utf8(r[..len].to_vec()).unwrap(), e.is_dir, e.size));
    }
    names.sort();
    let want = ["abs", "big.bin", "deep", "dirlink", "empty.txt", "esc", "fast", "grant", "hello.txt", "jail", "loop1", "loop2", "lost+found", "many", "owners", "private", "slow", "sparse.bin"];
    assert_eq!(names.iter().map(|n| n.0.as_str()).collect::<Vec<_>>(), want);
    let get = |n: &str| names.iter().find(|e| e.0 == n).unwrap().clone();
    assert!(get("deep").1 && get("dirlink").1, "a link to a directory lists as one");
    assert_eq!(get("fast").2, 11, "a link to a file lists its size");

    let mut count = 0;
    for i in 0.. {
        let n = name(&s, "many");
        if !outcome::served(dir.readdir(n, 0, i, out)).unwrap().present {
            break;
        }
        count += 1;
    }
    assert_eq!(count, 300);

    let out = Extent { off: OUT, len: STATFS_BYTES as u32 };
    let n = name(&s, "");
    assert_eq!(outcome::served(dir.statfs(n, 0, out)), Ok(()));
    let r = &s.borrow().host.region[OUT as usize..OUT as usize + 16];
    assert_eq!(u32::from_le_bytes(r[..4].try_into().unwrap()), service::STATFS_TYPE_EXT4);
    assert_eq!(u32::from_le_bytes(r[4..8].try_into().unwrap()), 1024);
}

#[test]
fn every_change_is_refused_read_only() {
    let s = service();
    let mut dir = DirClient::new(Loop(&s, DIR_BADGE));
    let n = name(&s, "hello.txt");
    assert_eq!(outcome::served(dir.openat(n, OpenFlags::WRITE.bits() as u32, 0)).map(|_| ()), Err(READ_ONLY));
    assert_eq!(outcome::served(dir.openat(n, (OpenFlags::READ | OpenFlags::CREATE).bits() as u32, 0)).map(|_| ()), Err(READ_ONLY));
    assert_eq!(outcome::served(dir.mkdirat(n)), Err(READ_ONLY));
    assert_eq!(outcome::served(dir.unlinkat(n, 0)), Err(READ_ONLY));
    assert_eq!(outcome::served(dir.renameat(n, n)), Err(READ_ONLY));
    assert_eq!(outcome::served(dir.truncateat(n, 0)), Err(READ_ONLY));
    let h = open(&s, "hello.txt").unwrap();
    let mut node = NodeClient::new(Loop(&s, badge(&s, h)));
    assert_eq!(outcome::served(node.write(Extent { off: DATA, len: 1 })), Err(READ_ONLY));
    assert_eq!(outcome::served(node.fsync()), Ok(()));
}

#[test]
fn names_outside_the_directory_and_extents_outside_the_region_are_refused() {
    let s = service();
    let mut dir = DirClient::new(Loop(&s, DIR_BADGE));
    let out = Extent { off: OUT, len: STAT_BYTES as u32 };
    for bad in ["/hello.txt", "../hello.txt", "deep/../../hello.txt"] {
        let n = name(&s, bad);
        assert_eq!(outcome::served(dir.statat(n, 0, out)), Err(outcome::BAD_ARGUMENT), "{bad}");
    }
    let n = name(&s, "deep/a/../a/b/c/leaf.txt");
    assert_eq!(outcome::served(dir.statat(n, 0, out)), Ok(()), "a .. that stays beneath");
    let n = name(&s, "nope");
    assert_eq!(outcome::served(dir.statat(n, 0, out)), Err(NOT_FOUND));
    let n = name(&s, "deep");
    assert_eq!(outcome::served(dir.openat(n, READ, 0)).map(|_| ()), Err(IS_DIR));
    let region = s.borrow().host.region.len() as u64;
    let n = name(&s, "hello.txt");
    assert_eq!(outcome::served(dir.statat(Extent { off: region - 2, len: 8 }, 0, out)), Err(outcome::BAD_ARGUMENT));
    assert_eq!(outcome::served(dir.statat(n, 0, Extent { off: region - 8, len: 64 })), Err(outcome::BAD_ARGUMENT));
    assert_eq!(outcome::served(dir.statat(n, 0, Extent { off: u64::MAX, len: 64 })), Err(outcome::BAD_ARGUMENT));
    let h = open(&s, "hello.txt").unwrap();
    let mut node = NodeClient::new(Loop(&s, badge(&s, h)));
    assert_eq!(outcome::served(node.read(Extent { off: region, len: 1 })), Err(outcome::BAD_ARGUMENT));
    // A node capability is not a directory, and the directory capability is not a node.
    let mut as_dir = DirClient::new(Loop(&s, badge(&s, h)));
    assert_eq!(outcome::served(as_dir.statat(n, 0, out)), Err(outcome::DENIED));
    let mut as_node = NodeClient::new(Loop(&s, DIR_BADGE));
    assert_eq!(outcome::served(as_node.fsync()), Err(outcome::DENIED));
}

#[test]
fn an_open_past_the_slots_revokes_the_oldest() {
    let s = service();
    let first = open(&s, "hello.txt").unwrap();
    for _ in 1..NODES {
        open(&s, "fast").unwrap();
    }
    assert!(s.borrow().host.revoked.is_empty());
    let mut node = NodeClient::new(Loop(&s, badge(&s, first)));
    assert_eq!(outcome::served(node.fsync()), Ok(()), "the oldest is touched, so another one goes");
    let again = open(&s, "hello.txt").unwrap();
    assert_eq!(s.borrow().host.revoked.len(), 1);
    assert_ne!(s.borrow().host.revoked[0], first);
    assert_eq!(read_file(&s, "hello.txt").unwrap(), b"hello ext4\n");
    let _ = again;
}

/// **An open's capability names that open and no other, across a restart of the server.** The two runs have different incarnations.
/// With one incarnation, opens are numbered alike. A stale badge is then the kernel epoch's problem (the endpoint's owner), not this server's.
/// **Canary.** `badge-slot-canary`: the badge is the slot.
#[test]
fn a_badge_from_an_earlier_server_reaches_nothing() {
    let old = service_as(1000);
    let h = open(&old, "hello.txt").unwrap();
    let stale = badge(&old, h);
    // The server dies. The next one opens another file into the same slot.
    let new = service_as(7);
    open(&new, "big.bin").unwrap();
    let mut node = NodeClient::new(Loop(&new, stale));
    assert_eq!(outcome::served(node.read(Extent { off: DATA, len: 16 })).map(|d| d.count), Err(outcome::NO_RESOURCE));
    // Within one server, a slot used again carries another badge.
    let s = service();
    let first = open(&s, "hello.txt").unwrap();
    for _ in 0..NODES {
        open(&s, "fast").unwrap();
    }
    assert!(s.borrow().host.revoked.contains(&first));
    let mut node = NodeClient::new(Loop(&s, badge(&s, first)));
    assert_eq!(outcome::served(node.fsync()), Err(outcome::NO_RESOURCE), "the revoked badge reaches the slot's new file");
}

/// The copy that was lent may still be out, so the slot is never used again.
#[test]
fn a_slot_whose_revoke_failed_is_not_reused() {
    let s = service();
    s.borrow_mut().host.revoke_ok = false;
    let first = open(&s, "hello.txt").unwrap();
    for _ in 1..NODES {
        open(&s, "fast").unwrap();
    }
    let n = DirClient::new(Loop(&s, DIR_BADGE)).openat(name(&s, "big.bin"), READ, 0);
    assert_eq!(outcome::served(n).map(|_| ()), Err(outcome::BUSY), "no slot can be freed");
    let mut node = NodeClient::new(Loop(&s, badge(&s, first)));
    let got = read_checked(&mut node, Extent { off: DATA, len: READ_MAX }).unwrap();
    assert_eq!(&s.borrow().host.region[DATA as usize..DATA as usize + got as usize], b"hello ext4\n");
}

#[test]
fn a_dir_call_without_the_kernels_badge_is_denied() {
    let s = service();
    let out = Extent { off: OUT, len: STAT_BYTES as u32 };
    let n = name(&s, "hello.txt");
    assert_eq!(outcome::served(DirClient::new(Loop(&s, 0)).statat(n, 0, out)), Err(outcome::DENIED));
    assert_eq!(outcome::served(DirClient::new(Loop(&s, DIR_BADGE)).statat(n, 0, out)), Ok(()));
}

fn open_beneath(s: &RefCell<Svc>, path: &str, floor: u32) -> Result<Vec<u8>, u32> {
    let n = name(s, path);
    let lent = outcome::served(DirClient::new(Loop(s, DIR_BADGE)).openat(n, READ, floor))?;
    let h = lent.get().expect("a served open lends a node").raw();
    let mut node = NodeClient::new(Loop(s, badge(s, h)));
    let got = read_checked(&mut node, Extent { off: DATA, len: READ_MAX })?;
    Ok(s.borrow().host.region[DATA as usize..DATA as usize + got as usize].to_vec())
}

/// `floor` leading components root the caller: a link resolves with them as its root, so `..` at the floor stays there and an absolute target starts again there.
/// The file of the same name at the volume's root is never read. A request name that climbs above the floor is malformed.
/// **Canary.** `escape-canary`: a restart or a `..` at the floor reaches the volume's root, and the reads below turn into `hello.txt`'s.
#[test]
fn link_escape_resolves_at_floor() {
    for spec in SPECS {
        let s = service_on(spec, 1);
        let n = spec.name;
        assert_eq!(open_beneath(&s, "jail/in", 1).unwrap(), b"jail data\n", "{n}");
        assert_eq!(open_beneath(&s, "jail/sub/up_in", 1).unwrap(), b"jail data\n", "{n}");
        for p in ["jail/out", "jail/sub/out2", "jail/abs"] {
            assert_eq!(open_beneath(&s, p, 1).unwrap(), JAIL_HELLO, "{n}: {p}");
            assert_eq!(open_beneath(&s, p, 0).unwrap(), b"hello ext4\n", "{n}: {p} from the root");
        }
        assert_eq!(open_beneath(&s, "jail/sub/up_in", 2), Err(NOT_FOUND), "{n}: rooted at jail/sub, ../data.txt is jail/sub/data.txt");
        assert_eq!(open_beneath(&s, "jail/../hello.txt", 1), Err(outcome::BAD_ARGUMENT), "{n}");
        let out = Extent { off: OUT, len: STAT_BYTES as u32 };
        let size = |floor| {
            let n = name(&s, "jail/abs");
            outcome::served(DirClient::new(Loop(&s, DIR_BADGE)).statat(n, floor, out)).unwrap();
            let r: [u8; STAT_BYTES] = s.borrow().host.region[OUT as usize..OUT as usize + STAT_BYTES].try_into().unwrap();
            azos_abi::fs::Stat::from_bytes(&r).size
        };
        assert_eq!((size(1), size(0)), (JAIL_HELLO.len() as u64, 11), "{n}");
    }
}

/// Listed at a floor, a link shows as what it names there, or as the link when it names nothing there; a directory link that names nothing there cannot be listed.
/// **Canary.** `escape-canary`: the same names are resolved at the volume's root.
#[test]
fn stat_statfs_resolve_at_floor() {
    let s = service();
    let dir = || DirClient::new(Loop(&s, DIR_BADGE));
    let out = Extent { off: OUT, len: READDIR_NAME_BYTES as u32 };
    let st = Extent { off: OUT, len: STATFS_BYTES as u32 };
    let n = name(&s, "jail/outdir");
    assert_eq!(outcome::served(dir().readdir(n, 1, 0, out)).map(|_| ()), Err(NOT_FOUND));
    assert_eq!(outcome::served(dir().statfs(n, 1, st)), Err(NOT_FOUND));
    assert_eq!(outcome::served(dir().statat(n, 1, Extent { off: OUT, len: STAT_BYTES as u32 })), Err(NOT_FOUND));
    assert!(outcome::served(dir().readdir(n, 0, 0, out)).unwrap().present, "from the root it is deep/a");
    assert_eq!(outcome::served(dir().statfs(n, 0, st)), Ok(()));
    let n = name(&s, "jail/indir");
    assert!(outcome::served(dir().readdir(n, 1, 0, out)).unwrap().present);
    assert_eq!(outcome::served(dir().statfs(n, 1, st)), Ok(()));

    let list = |floor: u32| {
        let mut seen = Vec::new();
        for i in 0.. {
            let n = name(&s, "jail");
            let e = outcome::served(dir().readdir(n, floor, i, out)).unwrap();
            if !e.present {
                break;
            }
            let r = &s.borrow().host.region[OUT as usize..OUT as usize + READDIR_NAME_BYTES];
            let len = r.iter().position(|&c| c == 0).unwrap();
            seen.push((String::from_utf8(r[..len].to_vec()).unwrap(), e.is_dir, e.size));
        }
        seen
    };
    let get = |l: &[(String, bool, u64)], n: &str| l.iter().find(|e| e.0 == n).unwrap().clone();
    let rooted = list(1);
    let jail_hello = JAIL_HELLO.len() as u64;
    assert!(!get(&rooted, "outdir").1 && get(&rooted, "outdir").2 == 9, "a link that names nothing at the floor lists as the link: {rooted:?}");
    assert!(get(&rooted, "out").2 == jail_hello && get(&rooted, "abs").2 == jail_hello, "links out list as the floor's file: {rooted:?}");
    assert!(get(&rooted, "indir").1 && get(&rooted, "in").2 == 10, "a link inside lists as its target");
    let whole = list(0);
    assert!(get(&whole, "outdir").1 && get(&whole, "out").2 == 11, "from the root the same links list as the root's");
}

/// Rooted at `grant`, a link to `private`, open, stat, listing and statfs are refused. From the root the link is the directory it names.
/// **Canary.** `escape-canary`: a link among the grant's components is not refused as Escape (it ends as NotDir), so the `DENIED` answers below become `NOT_DIR`.
#[test]
fn a_link_in_the_granted_directorys_path_is_refused() {
    let s = service();
    assert_eq!(open_beneath(&s, "grant/secret.txt", 1), Err(outcome::DENIED));
    assert_eq!(open_beneath(&s, "grant/secret.txt", 0).unwrap(), b"private\n");
    let dir = || DirClient::new(Loop(&s, DIR_BADGE));
    let n = name(&s, "grant/secret.txt");
    assert_eq!(outcome::served(dir().statat(n, 1, Extent { off: OUT, len: STAT_BYTES as u32 })), Err(outcome::DENIED));
    let n = name(&s, "grant");
    assert_eq!(outcome::served(dir().readdir(n, 1, 0, Extent { off: OUT, len: READDIR_NAME_BYTES as u32 })).map(|_| ()), Err(outcome::DENIED));
    assert_eq!(outcome::served(dir().statfs(n, 1, Extent { off: OUT, len: STATFS_BYTES as u32 })), Err(outcome::DENIED));
    assert!(outcome::served(dir().readdir(n, 0, 0, Extent { off: OUT, len: READDIR_NAME_BYTES as u32 })).unwrap().present);
}

/// One entry per call, from the cursor and its own inode, not from another scan of the directory.
/// **Canary.** `seen-resolve-canary`: every entry is resolved by path.
#[test]
fn listing_a_directory_costs_steps_linear_in_its_entries() {
    let s = service();
    let mut dir = DirClient::new(Loop(&s, DIR_BADGE));
    let out = Extent { off: OUT, len: READDIR_NAME_BYTES as u32 };
    let before = s.borrow().vol.work();
    let mut count = 0u64;
    for i in 0.. {
        let n = name(&s, "many");
        if !outcome::served(dir.readdir(n, 0, i, out)).unwrap().present {
            break;
        }
        count += 1;
    }
    assert_eq!(count, 300);
    let steps = s.borrow().vol.work() - before;
    assert!(steps <= 20 * (count + 1), "{steps} directory steps for {count} entries");
}

/// **Discriminates.** The walk to an entry and resolving the link that entry is share one step allowance, so one request cannot hold the server for twice the budget the client waits.
/// **Canary.** `seen-budget-canary`: resolving a listed entry starts a new allowance.
#[test]
fn one_directory_request_spends_one_step_allowance() {
    let s = service();
    let mut dir = DirClient::new(Loop(&s, DIR_BADGE));
    let out = Extent { off: OUT, len: READDIR_NAME_BYTES as u32 };
    let index = (0..)
        .find(|&i| {
            let n = name(&s, "");
            assert!(outcome::served(dir.readdir(n, 0, i, out)).unwrap().present, "the root lists \"slow\"");
            let r = &s.borrow().host.region[OUT as usize..OUT as usize + 4];
            r == b"slow"
        })
        .unwrap();
    let before = s.borrow().vol.work();
    let n = name(&s, "");
    outcome::served(dir.readdir(n, 0, index, out)).unwrap();
    let spent = (s.borrow().vol.work() - before) as u32;
    assert!(spent >= 3, "the walk and the link's path take steps: {spent}");
    s.borrow_mut().call_steps = spent;
    let n = name(&s, "");
    assert!(outcome::served(dir.readdir(n, 0, index, out)).is_ok(), "an allowance of what it spends is enough");
    s.borrow_mut().call_steps = spent - 1;
    let n = name(&s, "");
    assert_eq!(outcome::served(dir.readdir(n, 0, index, out)).map(|_| ()), Err(outcome::BUSY));
}

/// Owner, group and mode bits are foreign metadata: a set-id file of uid 1234 answers as a plain file of root's, with the same stat record, listing entry and bytes.
/// **Discriminates.** A mode, owner or group bit that reaches the kind, the rights or the size makes the two answers differ.
#[test]
fn owner_mode_change_no_answer() {
    for spec in SPECS {
        let s = service_on(spec, 1);
        let mut dir = DirClient::new(Loop(&s, DIR_BADGE));
        let mut stat = |p: &str| {
            let n = name(&s, p);
            outcome::served(dir.statat(n, 0, Extent { off: OUT, len: STAT_BYTES as u32 })).unwrap();
            s.borrow().host.region[OUT as usize..OUT as usize + STAT_BYTES].to_vec()
        };
        assert_eq!(stat("owners/setid.bin"), stat("owners/plain.bin"), "{}", spec.name);
        let mut listed = Vec::new();
        for i in 0..2 {
            let n = name(&s, "owners");
            let e = outcome::served(DirClient::new(Loop(&s, DIR_BADGE)).readdir(n, 0, i, Extent { off: OUT, len: READDIR_NAME_BYTES as u32 })).unwrap();
            listed.push((e.present, e.is_dir, e.size, e.cut));
        }
        assert_eq!(listed[0], listed[1], "{}", spec.name);
        assert_eq!(read_file(&s, "owners/setid.bin").unwrap(), b"same bytes\n", "{}", spec.name);
        assert_eq!(read_file(&s, "owners/plain.bin").unwrap(), b"same bytes\n", "{}", spec.name);
    }
}
