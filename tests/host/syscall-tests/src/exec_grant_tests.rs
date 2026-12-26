// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The launch check of an exec (`exec_grant.rs`), the one `SYS_SPAWN_EX` and the
// Linux `execve` share: the grant a spawn names by handle (`launch_grant`) or
// the personality names for an `execve` (`held_grant`), what it admits, and
// the one `exec-grant` record every answer leaves. The spawn and execve call
// sites are not compiled here; what they ask is `decide`.

use super::harness::{serial, table_handle, UserHandle};
use crate::exec_grant::{
    admit_execve, decide, floor_check, held_grant, launch_grant, record, take_session, Basis, OtherRow, Refused, RowAsks, RowRefusal, Site, SKIP_CHECK,
};
use crate::package_files::{self, PackageFile};
use azos_abi::error::Status;
use azos_caps::cap::targets;
use azos_abi::cap::CapPerms;
use azos_decision::{Rule, Verdict};
use azos_caps::seccomp::{package_profile, register_package_images, ImageProfile, PackageImage};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Once;

/// The profile of a package's program that declares no call.
fn whole_profile(image: &'static str, ifaces: &'static [u16]) -> ImageProfile {
    package_profile(image, ifaces, azos_abi::package::SYSCALLS, azos_abi::package::OPS).expect("the ceiling is within itself")
}

static NEXT_TID: AtomicU32 = AtomicU32::new(0x7400_0001);

/// A task bound to pool slot `slot`: callers alive together need slots of their own.
fn caller_in(slot: usize) -> u32 {
    let tid = NEXT_TID.fetch_add(1, Ordering::SeqCst);
    ipc_task_pool::shim_bind(tid, slot);
    azos_caps::cap_store::reset(tid);
    tid
}

fn caller() -> u32 {
    caller_in(49)
}

fn pkg_target(id: &[u8; 32]) -> String {
    format!("pkg.{}", id.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

const PKG_A: [u8; 32] = [0xA1; 32];
const PKG_B: [u8; 32] = [0xB2; 32];
const PKG_LOW: [u8; 32] = [0xC3; 32];
const MEMBER: [u8; 32] = [0x11; 32];
/// A second program under the row `MEMBER` leads.
const HELPER: [u8; 32] = [0x12; 32];
const LOW: [u8; 32] = [0x77; 32];
const STRANGER: [u8; 32] = [0x22; 32];
/// Two versions of one service and a second service, for `node_dh` (`link_key_guards.rs`).
pub(super) const NODE_SVC: &str = "NODESVC.ELF";
pub(super) const NODE_SVC_V1: [u8; 32] = [0xD1; 32];
pub(super) const NODE_SVC_V2: [u8; 32] = [0xD2; 32];
pub(super) const NODE_OTHER: [u8; 32] = [0xD3; 32];
/// The same row name under another signer or package name.
pub(super) const NODE_SVC_FOREIGN: [u8; 32] = [0xD5; 32];
pub(super) const OWNER_A: [u8; 32] = [0x0A; 32];
pub(super) const OWNER_B: [u8; 32] = [0x0B; 32];

/// The table is bound once per process. Both versions appear here to model successive boots.
pub(super) fn applied() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let table = Box::leak(
            vec![
                PackageImage { digest: MEMBER, package: PKG_A, owner: OWNER_A, below_floor: false, profile: whole_profile("MEMBER.ELF", &[]) },
                PackageImage { digest: HELPER, package: PKG_A, owner: OWNER_A, below_floor: false, profile: whole_profile("MEMBER.ELF", &[]) },
                PackageImage { digest: LOW, package: PKG_LOW, owner: OWNER_A, below_floor: true, profile: whole_profile("LOWPKG.ELF", &[]) },
                PackageImage { digest: NODE_SVC_V1, package: PKG_A, owner: OWNER_A, below_floor: false, profile: whole_profile(NODE_SVC, &[]) },
                PackageImage { digest: NODE_SVC_V2, package: PKG_B, owner: OWNER_A, below_floor: false, profile: whole_profile(NODE_SVC, &[]) },
                PackageImage { digest: NODE_SVC_FOREIGN, package: PKG_B, owner: OWNER_B, below_floor: false, profile: whole_profile(NODE_SVC, &[]) },
                PackageImage { digest: NODE_OTHER, package: PKG_A, owner: OWNER_A, below_floor: false, profile: whole_profile("OTHER.ELF", &[]) },
            ]
            .into_boxed_slice(),
        );
        assert!(register_package_images(table));
        // `HELPER` is a file of the set `MEMBER` leads; the other one has the name of a shipped program.
        let files: &'static [PackageFile] = Box::leak(Box::new([
            PackageFile { file: "HELPER.ELF", row: "MEMBER.ELF" },
            PackageFile { file: "SH.ELF", row: "MEMBER.ELF" },
        ]));
        assert!(package_files::register(files));
        assert!(!package_files::register(files), "listed once per boot");
    });
}

/// The records of `rule` since `since`, as (verdict, subject, n).
fn records(since: u64) -> Vec<(u8, u32, [u64; 3])> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.seq > since && r.rule == Rule::ExecGrant as u8 {
            v.push((r.verdict, r.subject, r.n));
        }
    });
    v
}

fn prefix(d: &[u8; 32]) -> u64 {
    u64::from_be_bytes(d[..8].try_into().unwrap())
}

/// A launch grant on `target` minted into `tid`, as the handle word a spawn passes.
fn mint(tid: u32, target: &str) -> u64 {
    azos_ipc::launch_cap::launch_grant_cap(tid, target, CapPerms::EXEC).unwrap().raw().user_word(tid)
}

/// `SYS_SPAWN_EX`'s check: the grant `handle` names, then the decision on it.
fn spawn(tid: u32, handle: u64, image: &str, digest: &[u8; 32]) -> Result<Basis, Refused> {
    let grant = launch_grant(tid, handle).expect("the handle resolves");
    decide(tid, Site::SpawnEx, Some(grant), image, digest)
}

/// The Linux `execve`'s check, into a row that takes the process as it is.
fn execve(tid: u32, image: &str, digest: &[u8; 32]) -> Result<Basis, Refused> {
    admit_execve(tid, image, digest, Some(OtherRow { principal: None, refusal: None }))
}

const ASKS_NOTHING: RowAsks =
    RowAsks { reserved: false, other_trust: false, shadow: false, locked_forks: false, partition: false, no_room: false };

/// Mutants `exec-locked-row-forks`, `exec-shadow-entered`, `exec-short-room-entered`.
#[test]
fn each_row_ask_refuses() {
    assert_eq!(ASKS_NOTHING.refusal(), None);
    for (asks, why) in [
        (RowAsks { reserved: true, ..ASKS_NOTHING }, RowRefusal::Reserved),
        (RowAsks { other_trust: true, ..ASKS_NOTHING }, RowRefusal::OtherTrust),
        (RowAsks { shadow: true, ..ASKS_NOTHING }, RowRefusal::Shadow),
        (RowAsks { locked_forks: true, ..ASKS_NOTHING }, RowRefusal::LockedForks),
        (RowAsks { partition: true, ..ASKS_NOTHING }, RowRefusal::Partition),
        (RowAsks { no_room: true, ..ASKS_NOTHING }, RowRefusal::NoRoom),
    ] {
        assert_eq!(asks.refusal(), Some(why));
    }
}

/// An `execve` its target row refuses leaves one record, a refusal, and no use of the grant is spent. Mutant `exec-refused-as-admitted`.
#[test]
fn refused_row_is_recorded_once() {
    use azos_caps::cap::{caveat, quota};
    let _g = serial();
    let tid = caller();
    let digest = [0x6B; 32];
    caveated_grant(tid, "XGRANT07.ELF", caveat::QUOTA, quota::count(1).unwrap());
    let into = |refusal| admit_execve(tid, "XGRANT07.ELF", &digest, Some(OtherRow { principal: None, refusal }));
    let since = azos_decision::total();
    assert_eq!(into(Some(RowRefusal::Shadow)).unwrap_err().basis, Basis::RowRefused);
    assert_eq!(records(since), vec![(Verdict::Refuse as u8, tid, [prefix(&digest), Basis::RowRefused as u64, Site::Execve as u64])]);
    let since = azos_decision::total();
    assert_eq!(into(None), Ok(Basis::Image), "the grant's one use is still there");
    assert_eq!(records(since).len(), 1);
}

/// Each program of a set runs under the row of its leader, by its bytes: a grant on that row starts it, by a spawn and by an `execve`,
/// a grant on the program's own file name starts nothing, and a program nobody bound has no row. Mutant `exec-table-unsorted`.
#[test]
fn a_set_shares_its_row() {
    use azos_caps::seccomp::image_for_digest;
    let _g = serial();
    applied();
    let tid = caller();
    let grant = mint(tid, "MEMBER.ELF");
    for digest in [MEMBER, HELPER] {
        let image = image_for_digest(&digest).expect("bound").image;
        assert_eq!(image, "MEMBER.ELF");
        assert_eq!(spawn(tid, grant, image, &digest), Ok(Basis::Image));
        assert_eq!(execve(tid, image, &digest), Ok(Basis::Image));
        assert_eq!(admit_execve(tid, image, &digest, None), Ok(Basis::OwnRow));
    }
    let other = caller();
    let grant = mint(other, "HELPER.ELF");
    assert_eq!(spawn(other, grant, "MEMBER.ELF", &HELPER).unwrap_err().basis, Basis::NoGrant);
    assert!(image_for_digest(&STRANGER).is_none(), "an unknown digest stays unbound");
}

/// Into its own row an `execve` needs no grant, and is still held to the security floor.
#[test]
fn own_row_needs_no_grant() {
    let _g = serial();
    applied();
    let tid = caller();
    let since = azos_decision::total();
    assert_eq!(admit_execve(tid, "MEMBER.ELF", &MEMBER, None), Ok(Basis::OwnRow));
    assert_eq!(records(since), vec![(Verdict::Admit as u8, tid, [prefix(&MEMBER), Basis::OwnRow as u64, Site::Execve as u64])]);
    #[cfg(feature = "pkg-sec-floor")]
    assert_eq!(admit_execve(tid, "LOWPKG.ELF", &LOW, None).unwrap_err().basis, Basis::BelowSecFloor);
}

/// **A grant on the image admits it, and any other image is refused**; each
/// answer is one record naming the task, the digest, the basis and the site.
///
/// **Canary.** Make `covers` answer `Some(Basis::Image)` always (or arm
/// `SKIP_CHECK`): the refusal assertions go red.
#[test]
fn an_image_grant_admits_that_image_only() {
    let _g = serial();
    let tid = caller();
    let img = "XGRANT01.ELF";
    let h = mint(tid, img);
    let digest = [0x33; 32];

    let since = azos_decision::total();
    assert_eq!(spawn(tid, h, img, &digest), Ok(Basis::Image));
    assert_eq!(records(since), vec![(Verdict::Admit as u8, tid, [prefix(&digest), Basis::Image as u64, Site::SpawnEx as u64])]);

    // An image another task holds a grant on is not this task's.
    azos_ipc::launch_cap::launch_resource(b"XGRANT02.ELF").unwrap();
    let since = azos_decision::total();
    assert!(execve(tid, "XGRANT02.ELF", &digest).is_err());
    assert!(execve(tid, "XNOGRANT.ELF", &digest).is_err(), "an image no grant names");
    assert_eq!(
        records(since),
        vec![(Verdict::Refuse as u8, tid, [prefix(&digest), Basis::NoGrant as u64, Site::Execve as u64]); 2]
    );
}

/// **The grant is on the bytes' image, not on the name the caller typed**: the
/// check takes the image the digest resolved to. A task holding no grant is
/// refused whatever the path was.
#[test]
fn a_task_with_no_grant_is_refused() {
    let _g = serial();
    let tid = caller();
    azos_ipc::launch_cap::launch_resource(b"XGRANT03.ELF").unwrap();
    assert_eq!(held_grant(tid, "XGRANT03.ELF", &[0x44; 32]), None);
    assert!(execve(tid, "XGRANT03.ELF", &[0x44; 32]).is_err());
}

/// **A spawn names its grant by handle, and only a `Cap<Launch>` with `EXEC`
/// is one**: 0, a word past 32 bits, a closed handle, a handle of another kind
/// and a launch handle without `EXEC` are refused with their typed status.
///
/// **Canary.** `spawn-launch-unchecked-canary`: the word is not resolved.
#[test]
fn a_spawn_names_its_grant() {
    let _g = serial();
    let tid = caller();
    let h = mint(tid, "XGRANT05.ELF");
    assert_eq!(launch_grant(tid, h), Ok(azos_ipc::launch_cap::launch_resource_of(b"XGRANT05.ELF").unwrap()));
    let stale = Status::CapStale.to_syscall_ret();
    assert_eq!(launch_grant(tid, 0), Err(stale), "no handle");
    assert_eq!(launch_grant(tid, h ^ 1 << 40), Err(stale), "a stray bit");
    let other = azos_caps::cap_store::grant::<targets::Port>(tid, CapPerms::READ, 1).unwrap().raw().user_word(tid);
    assert_eq!(launch_grant(tid, other), Err(Status::CapKind.to_syscall_ret()), "another kind");
    let unrighted = azos_caps::cap_store::grant::<targets::Launch>(tid, CapPerms::READ, 0).unwrap().raw().user_word(tid);
    assert_eq!(launch_grant(tid, unrighted), Err(Status::CapPerms.to_syscall_ret()), "no EXEC");
    azos_caps::cap_store::with_table(tid, |t| t.delete_where(|_, _| true));
    assert_eq!(launch_grant(tid, h), Err(stale), "a handle the task no longer holds");
    assert_eq!(launch_grant(caller_in(50), h), Err(stale), "another task's handle");
}

/// **A grant admits its own image only**: a spawn that names the grant of one
/// image for the bytes of another is refused, with a record, whatever else
/// the task holds.
///
/// **Canary.** `spawn-launch-any-grant-canary`: any grant admits any image.
#[test]
fn a_grant_names_one_image() {
    let _g = serial();
    let tid = caller();
    let mine = mint(tid, "XGRANT06.ELF");
    let _also = mint(tid, "XGRANT07.ELF");
    let digest = [0x68; 32];
    let since = azos_decision::total();
    let refused = spawn(tid, mine, "XGRANT07.ELF", &digest).unwrap_err();
    assert_eq!(refused.basis, Basis::NoGrant);
    assert_eq!(records(since), vec![(Verdict::Refuse as u8, tid, [prefix(&digest), Basis::NoGrant as u64, Site::SpawnEx as u64])]);
    assert_eq!(spawn(tid, mine, "XGRANT06.ELF", &digest), Ok(Basis::Image));
}

/// **`CAP_INFO_LAUNCH` answers the caller's handle on a target it names**, the
/// word a spawn takes; a target it holds no grant on is `NotFound`, a name that
/// is no target `Invalid`, an unmapped name `Fault`.
#[test]
fn grants_are_found_by_name() {
    use super::invoke_guards::{ring3, SCRATCH};
    let _g = serial();
    let (tid, page) = ring3();
    let h = mint(tid, "XGRANT08.ELF");
    let put = |name: &[u8]| {
        // SAFETY: `page` is the host's view of the mapped scratch page; the
        // names are far shorter than it.
        unsafe { core::ptr::copy_nonoverlapping(name.as_ptr(), page, name.len()) };
        crate::exec_grant::sys_lookup(SCRATCH as u64, name.len() as u64)
    };
    assert_eq!(put(b"XGRANT08.ELF"), h as i64);
    azos_ipc::launch_cap::launch_resource(b"XGRANT09.ELF").unwrap();
    assert_eq!(put(b"XGRANT09.ELF"), Status::NotFound.to_syscall_ret(), "a target it holds no grant on");
    assert_eq!(put(b"XNOROW00.ELF"), Status::NotFound.to_syscall_ret(), "a target no grant names");
    assert_eq!(put(b"xgrant08.elf"), Status::Invalid.to_syscall_ret(), "no image name");
    assert_eq!(put(b""), Status::Invalid.to_syscall_ret());
    assert_eq!(crate::exec_grant::sys_lookup(0x10, 12), Status::Fault.to_syscall_ret());
    let pkg = pkg_target(&PKG_B);
    let hp = mint(tid, &pkg);
    assert_eq!(put(pkg.as_bytes()), hp as i64, "a package grant, by its target");
}

/// A caller that knows a program of a set by its file gets the grant on the row its bytes run under, and that grant starts it. A
/// file that has the name of a shipped program leads nobody away from that program's grant. Mutants `exec-set-by-file-name`,
/// `exec-set-file-over-shipped`.
#[test]
fn set_file_finds_its_row() {
    use super::invoke_guards::{ring3, SCRATCH};
    let _g = serial();
    applied();
    let (tid, page) = ring3();
    let find = |name: &[u8]| {
        // SAFETY: `page` is the host's view of the mapped scratch page; the
        // names are far shorter than it.
        unsafe { core::ptr::copy_nonoverlapping(name.as_ptr(), page, name.len()) };
        crate::exec_grant::sys_lookup(SCRATCH as u64, name.len() as u64)
    };
    assert_eq!(find(b"HELPER.ELF"), Status::NotFound.to_syscall_ret(), "no grant on the row");
    let row = mint(tid, "MEMBER.ELF");
    assert_eq!(find(b"HELPER.ELF"), row as i64);
    assert_eq!(spawn(tid, row, "MEMBER.ELF", &HELPER), Ok(Basis::Image));
    let shell = mint(tid, "SH.ELF");
    assert_eq!(find(b"SH.ELF"), shell as i64);
    assert_eq!(package_files::row_of_file(b"XNOFILE.ELF"), b"XNOFILE.ELF", "a file no package has");
}

/// **A package grant admits the images the package carries, and no others**:
/// an image of another package, bytes no package carries, and a task holding a
/// grant on another package are refused.
///
/// **Canary.** Resolve `package_of_digest` to `None`, or skip the `filter`
/// over `holds` in `held_grant`: the admission or a refusal goes red.
#[test]
fn a_package_grant_admits_the_packages_images_only() {
    let _g = serial();
    applied();
    let holder = caller_in(49);
    azos_ipc::launch_cap::launch_grant_cap(holder, &pkg_target(&PKG_A), CapPerms::EXEC).unwrap();
    let other = caller_in(50);
    azos_ipc::launch_cap::launch_grant_cap(other, &pkg_target(&PKG_B), CapPerms::EXEC).unwrap();
    let none = caller_in(45);

    let since = azos_decision::total();
    assert_eq!(execve(holder, "MEMBER.ELF", &MEMBER), Ok(Basis::Package));
    assert_eq!(records(since), vec![(Verdict::Admit as u8, holder, [prefix(&MEMBER), Basis::Package as u64, Site::Execve as u64])]);

    assert!(execve(holder, "MEMBER.ELF", &STRANGER).is_err(), "bytes no package carries");
    assert!(execve(other, "MEMBER.ELF", &MEMBER).is_err(), "a grant on another package");
    assert!(execve(none, "MEMBER.ELF", &MEMBER).is_err(), "no grant at all");
    // A spawn naming the package's handle is admitted as the package's.
    let h = azos_ipc::launch_cap::launch_grant_cap(holder, &pkg_target(&PKG_A), CapPerms::EXEC).unwrap();
    assert_eq!(spawn(holder, h.raw().user_word(holder), "MEMBER.ELF", &MEMBER), Ok(Basis::Package));
}

/// **An image grant and a package grant are independent**: the image's own
/// grant admits it as an image even where its package is not granted.
#[test]
fn an_image_grant_wins_over_an_ungranted_package() {
    let _g = serial();
    applied();
    let tid = caller();
    azos_ipc::launch_cap::launch_grant_cap(tid, "MEMBER.ELF", CapPerms::EXEC).unwrap();
    assert_eq!(execve(tid, "MEMBER.ELF", &MEMBER), Ok(Basis::Image));
}

/// **The refusals the callers write themselves** (bytes bound to no image,
/// a native row) are records of the same rule, with their own basis.
#[test]
fn a_caller_records_its_own_refusals() {
    let _g = serial();
    let tid = caller();
    let since = azos_decision::total();
    record(tid, Site::Execve, Basis::Unbound, &[0x55; 32]);
    record(tid, Site::Execve, Basis::NotLinuxRow, &[0x56; 32]);
    record(tid, Site::Execve, Basis::OwnRow, &[0x57; 32]);
    let r = records(since);
    assert_eq!(r.iter().map(|x| (x.0, x.2[1])).collect::<Vec<_>>(), vec![
        (Verdict::Refuse as u8, Basis::Unbound as u64),
        (Verdict::Refuse as u8, Basis::NotLinuxRow as u64),
        (Verdict::Admit as u8, Basis::OwnRow as u64),
    ]);
}

/// **A user-session spawn without a login grant is a sealed-log refusal**:
/// one `exec-grant` Refuse naming the caller, nothing loaded yet.
///
/// **Canary.** Drop the `record` call in `take_session`: zero records.
#[test]
fn ungranted_session_spawn_is_recorded() {
    let _g = serial();
    let tid = caller();
    let since = azos_decision::total();
    let refused = take_session(tid).expect_err("no login grant was armed");
    assert_eq!(refused.basis, Basis::NoGrant);
    assert_eq!(records(since), vec![(Verdict::Refuse as u8, tid, [0, Basis::NoGrant as u64, Site::SpawnEx as u64])]);
}

/// A person who logs in at the console gets a session clean of what the login service had read. No other grant does, and no
/// program whose row does not name the user. Mutants `session-any-origin`, `session-labels-any-tool`.
#[test]
fn only_a_console_login_starts_clean() {
    use azos_abi::ipc_msg::LABEL_REMOTE;
    use azos_ipc::endpoint::label;
    use azos_sched::domain::LoginOrigin::{Console, Ssh, SshConfirmed, Unproven};
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let _g = serial();
    label::__reset_for_tests();
    let mut topo = Box::new(azos_topology::Topology::empty());
    let sched = b"[class.person]\ncpu_budget_min_pct = 5\npolicy = \"fair\"\nprincipal = \"user\"\n\
        [class.plain]\ncpu_budget_min_pct = 5\npolicy = \"fair\"\n";
    let caps = b"format = 1\n[task.OWNROW.ELF]\nprincipal = \"user\"\ncaps = []\n\
        [task.CLASSROW.ELF]\nclass = \"person\"\ncaps = []\n\
        [task.NOBODY.ELF]\nclass = \"plain\"\ncaps = []\n";
    azos_topology::parse_sched(sched, &mut topo).expect("SCHED");
    azos_topology::parse_caps(caps, &mut topo).expect("CAPS");
    let (service, child) = (caller_in(48), caller_in(49));
    label::absorb(service, LABEL_REMOTE);
    let keeps = |image: &str, origin| {
        let row = topo.tasks().iter().position(|t| t.name.as_str() == image).expect("the row");
        azos_sched::seed_row::shim_unbind_row(child);
        azos_sched::seed_row::shim_bind_row(child, row);
        label::descend(service, child);
        assert_eq!(label::effective(child), LABEL_REMOTE, "a child starts with its starter's");
        crate::exec_grant::begin_session(Some(&topo), child, origin);
        label::effective(child) != 0
    };
    for image in ["OWNROW.ELF", "CLASSROW.ELF"] {
        assert_eq!([Console, Ssh, SshConfirmed([0; 2]), Unproven].map(|o| keeps(image, o)), [false, true, true, true], "{image}");
    }
    assert_eq!([Console, Ssh, Unproven].map(|o| keeps("NOBODY.ELF", o)), [true; 3], "a tool is nobody's session");
    label::descend(service, child);
    crate::exec_grant::begin_session(None, child, Console);
    assert_eq!(label::effective(child), LABEL_REMOTE, "no rows, no session");
    azos_sched::seed_row::shim_unbind_row(child);
    label::__reset_for_tests();
    for t in [service, child] {
        ipc_task_pool::shim_kill(t);
    }
}

/// **The canary switch finds a grant on every image** (what the runtime
/// canary `exec-grant-skip` arms), and only in a `canary-runtime` build; with
/// it off the check is what the tests above say.
///
/// **Canary.** Read `SKIP_CHECK` in every build: the default build's
/// `skipped` line reads `Ok`.
#[test]
fn the_skip_switch_is_the_only_way_past_the_check() {
    let _g = serial();
    let tid = caller();
    azos_ipc::launch_cap::launch_resource(b"XGRANT04.ELF").unwrap();
    assert!(execve(tid, "XGRANT04.ELF", &[0x66; 32]).is_err());
    SKIP_CHECK.store(true, Ordering::Relaxed);
    let skipped = execve(tid, "XGRANT04.ELF", &[0x66; 32]);
    SKIP_CHECK.store(false, Ordering::Relaxed);
    if cfg!(feature = "canary-runtime") {
        assert_eq!(skipped, Ok(Basis::Image));
    } else {
        assert!(skipped.is_err(), "outside a canary-runtime build the switch admits nothing");
    }
    assert!(execve(tid, "XGRANT04.ELF", &[0x66; 32]).is_err());
}

/// A launch grant on `target` whose warrant carries one `kind` caveat, the
/// only grant on it `tid` holds.
fn caveated_grant(tid: u32, target: &str, kind: u8, arg: u64) -> u64 {
    let plain = mint(tid, target);
    let h = super::harness::caveated(tid, plain, kind, arg);
    let gone = azos_caps::cap_store::with_table(tid, |t| t.delete_raw(table_handle(tid, plain as u64)));
    assert_eq!(gone, Some(true));
    h
}

/// **A caveat on a held grant binds the `execve` as it binds the spawn**: an
/// `OP_MASK` without the launch's class refuses both sites, and a one-use
/// `QUOTA` admits one `execve`.
///
/// **Canary.** Let `holds` ask the presence probe
/// (`holds_kind_resource_uncontained`): the masked `execve` and the second
/// quota `execve` read `Ok`.
#[test]
fn held_grant_caveats_bind_execve() {
    use azos_abi::invoke::{CLASS_READ, CLASS_CTL};
    use azos_caps::cap::{caveat, quota};
    let _g = serial();
    let digest = [0x5A; 32];
    let tid = caller();
    let masked = caveated_grant(tid, "XGRANT05.ELF", caveat::OP_MASK, super::harness::classes(&[CLASS_READ]));
    assert!(launch_grant(tid, masked).is_err(), "the spawn refuses a mask without the launch class");
    assert!(execve(tid, "XGRANT05.ELF", &digest).is_err(), "and so does the execve");

    let tid = caller();
    let allowed = caveated_grant(tid, "XGRANT05.ELF", caveat::OP_MASK, super::harness::classes(&[CLASS_CTL]));
    assert!(launch_grant(tid, allowed).is_ok(), "positive control: the launch class passes");
    assert_eq!(execve(tid, "XGRANT05.ELF", &digest), Ok(Basis::Image));

    let tid = caller();
    caveated_grant(tid, "XGRANT06.ELF", caveat::QUOTA, quota::count(1).unwrap());
    assert_eq!(execve(tid, "XGRANT06.ELF", &digest), Ok(Basis::Image), "the one use");
    assert!(execve(tid, "XGRANT06.ELF", &digest).is_err(), "is spent by the first execve");
}

/// **A program of a package below its security floor is refused whatever the
/// caller holds**: a grant on the image and a grant on the package both admit
/// every other program, and this one is refused with the basis that says why,
/// at both sites. The grant check itself is untouched (`held_grant` still finds
/// the grant): the floor is policy, written as its own record.
///
/// **Canary** `exec-floor-canary`: `decide` does not look at the floor and the
/// refusal assertions go red.
#[cfg(feature = "pkg-sec-floor")]
#[test]
fn a_package_below_its_security_floor_is_refused_whatever_the_grants() {
    let _g = serial();
    applied();
    let tid = caller();
    azos_ipc::launch_cap::launch_grant_cap(tid, &pkg_target(&PKG_LOW), CapPerms::EXEC).unwrap();
    azos_ipc::launch_cap::launch_grant_cap(tid, "LOWPKG.ELF", CapPerms::EXEC).unwrap();
    let grant = held_grant(tid, "LOWPKG.ELF", &LOW);
    assert!(grant.is_some(), "the caller holds the grants");

    for site in [Site::SpawnEx, Site::Execve] {
        let since = azos_decision::total();
        let refused = decide(tid, site, grant, "LOWPKG.ELF", &LOW).unwrap_err();
        assert_eq!(refused.basis, Basis::BelowSecFloor, "{site:?}");
        assert!(refused.why().contains("security floor"), "the log line names the floor, not a missing grant");
        assert_eq!(refused.action(), crate::exec_grant::ACTION_BELOW_FLOOR, "and so does the counter");
        assert_eq!(
            records(since),
            vec![(Verdict::Refuse as u8, tid, [prefix(&LOW), Basis::BelowSecFloor as u64, site as u64])],
            "one record, naming the floor"
        );
    }
    assert!(!Basis::BelowSecFloor.admitted());

    // The same caller launches a package program that is not below its floor.
    let h = mint(tid, &pkg_target(&PKG_A));
    assert_eq!(spawn(tid, h, "MEMBER.ELF", &MEMBER), Ok(Basis::Package));
}

/// **An exec that needs no grant is judged by the floor too**: the Linux
/// `execve` into the caller's own row and the autorun loader call `floor_check`.
#[cfg(feature = "pkg-sec-floor")]
#[test]
fn the_floor_is_checked_without_a_grant_too() {
    let _g = serial();
    applied();
    let tid = caller();
    let since = azos_decision::total();
    for site in [Site::Execve, Site::Autorun] {
        assert_eq!(floor_check(tid, site, &LOW).unwrap_err().basis, Basis::BelowSecFloor);
        assert_eq!(floor_check(tid, site, &MEMBER), Ok(()));
    }
    assert_eq!(records(since).iter().map(|r| r.2[2]).collect::<Vec<_>>(), [Site::Execve as u64, Site::Autorun as u64]);
}

/// **A build without PKG_SEC_FLOOR_ENFORCE does not look**: the same program
/// starts for a caller that holds its grant.
#[cfg(not(feature = "pkg-sec-floor"))]
#[test]
fn without_the_policy_a_package_below_its_floor_starts() {
    let _g = serial();
    applied();
    let tid = caller();
    let h = mint(tid, &pkg_target(&PKG_LOW));
    assert_eq!(spawn(tid, h, "LOWPKG.ELF", &LOW), Ok(Basis::Package));
}

/// **A refused module is a decision record.** Each way `DOMAIN_MODULE_VERIFY`
/// and `DOMAIN_MODULE_MAP_X` refuse a module (`module_ops.rs`) writes an
/// `ExecGrant` refusal at site `Module` naming the basis and the address (or the
/// digest prefix); a MAP_X the text digest refuses is `ModulePostReloc`, appended after the others so the
/// numbers already written keep their meaning. The syscalls themselves are not
/// hosted here; the QEMU rows of the native module host drive them.
///
/// **Canary** `module-refusal-silent-canary`: the refusal leaves an errno only.
#[test]
fn a_refused_module_is_a_decision_record() {
    use crate::exec_grant::record_module_refusal;
    let _g = serial();
    let tid = caller();
    let since = azos_decision::total();
    for (basis, first) in [
        (Basis::ModuleUnlisted, 0xDEAD_BEEF_0000_0001),
        (Basis::ModulePages, 0x7000_0000),
        (Basis::ModuleWindow, 0x7000_1000),
        (Basis::ModuleMemory, 0x7000_2000),
        (Basis::ModuleWx, 0x7000_3000),
        (Basis::ModulePostReloc, 0x7000_4000),
        (Basis::ModuleFloor, 7),
    ] {
        assert_ne!(record_module_refusal(tid, basis, first), 0, "{basis:?} left no record");
    }
    let got = records(since);
    assert_eq!(got.len(), 7, "{got:?}");
    assert!(got.iter().all(|r| r.0 == Verdict::Refuse as u8 && r.1 == tid && r.2[2] == Site::Module as u64));
    assert_eq!(got[0].2, [0xDEAD_BEEF_0000_0001, Basis::ModuleUnlisted as u64, Site::Module as u64]);
    assert_eq!(got[5].2, [0x7000_4000, 14, Site::Module as u64], "the post-relocation refusal has a basis of its own");
    assert_eq!(got[6].2, [7, 15, Site::Module as u64], "a floor that was not kept names its epoch");
}

#[test]
fn unconfirmed_starts_are_recorded() {
    let _g = serial();
    let tid = caller();
    let since = azos_decision::total();
    let mut left = vec![5, 3];
    crate::exec_grant::record_unconfirmed(tid, || left.pop());
    let got: Vec<_> = records(since).iter().map(|r| (r.0, r.1, r.2)).collect();
    let want = |epoch| (Verdict::Refuse as u8, tid, [epoch, Basis::ModuleUnconfirmed as u64, Site::Module as u64]);
    assert_eq!(got, [want(3), want(5)]);
}

/// An exec never changes who a process acts as. Canary `exec-any-principal-canary`.
#[test]
fn exec_keeps_its_principal() {
    use crate::exec_grant::principal_check;
    use azos_abi::ipc_msg::principal_bit;
    const USER: u8 = 2;
    const AGENT: u8 = 3;
    let _g = serial();
    let tid = caller();
    let agent = principal_bit(AGENT);
    let since = azos_decision::total();
    for named in [None, Some(AGENT)] {
        assert_eq!(principal_check(tid, Site::Execve, agent, named, &[7; 32]), Ok(()), "{named:?}");
    }
    assert!(records(since).is_empty(), "an exec that goes on is the grant's to record");
    // Another principal, one of two, and a process nobody labelled.
    for (held, named) in [(agent, USER), (agent, 0), (agent | principal_bit(USER), USER), (0, AGENT)] {
        let r = principal_check(tid, Site::Execve, held, Some(named), &[7; 32]).unwrap_err();
        assert_eq!(r.basis, Basis::OtherPrincipal, "held {held:#x}, named {named}");
        assert_ne!(r.receipt, 0);
    }
    let got = records(since);
    assert_eq!(got.len(), 4, "{got:?}");
    assert!(got.iter().all(|r| r.0 == Verdict::Refuse as u8 && r.1 == tid && r.2 == [0x0707_0707_0707_0707, Basis::OtherPrincipal as u64, Site::Execve as u64]));
}
