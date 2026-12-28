// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The `block` endpoint scoped to one partition.
//
// The stage-0 gate row: "a partition cap writing one LBA
// outside it is refused AND recorded". The io_ring op-table entry
// (`block_host::block_io`) and the `Block` interface's `sectors` are driven
// with a partition table published through the REAL
// `azos_drv_block::partition` (pulled by the drivers shim) and the device
// stood in by a probe (`shims/drivers`, `set_blk_probe`) that records the
// ABSOLUTE sector and the count it was asked for. The capability and op-class
// checks in front of it are the ring's (`ioring_ops_guards.rs`, and the ring's
// own tests in `crates/core/ipc`); this file is the scope.

use super::harness::serial;
use crate::block_host::{BlockServer, BLOCK_SCOPE_REFUSALS};
use crate::khost::Caller;
use azos_abi::cap::{CapKind, CapPerms, ty};
use azos_abi::error::Status;
use azos_devif::{outcome, Block};
use azos_drv_api::block::BlockError;
use azos_drv_block::blkdev::set_blk_probe;
use azos_drv_block::partition::{self, Partition, Scheme, Table, MAX_PARTS};
use azos_drv_block::registry::{self, Disk, Life};
use azos_ipc::io_ring::IO_ERR_PERM;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

static NEXT_TID: AtomicU32 = AtomicU32::new(0x7600_0001);
fn fresh_tid() -> u32 {
    NEXT_TID.fetch_add(1, Ordering::SeqCst)
}

/// Shared with `hw_cap_guards.rs`; every test resets the table it binds.
const SLOT: usize = 58;

static SEEN: Mutex<Vec<(u8, u32, bool)>> = Mutex::new(Vec::new());
/// Every request that reached the device: `(write, absolute sector, count)`.
static DEVICE: Mutex<Vec<(bool, u64, u32)>> = Mutex::new(Vec::new());

fn recorder(kind_code: u8, target: u32, need_write: bool) {
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((kind_code, target, need_write));
}

fn seen() -> Vec<(u8, u32, bool)> {
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn device() -> Vec<(bool, u64, u32)> {
    DEVICE.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// A device that fills a read with the sector number's low byte and notes the
/// request; a write is only noted.
fn probe(write: bool, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), BlockError> {
    DEVICE.lock().unwrap_or_else(|e| e.into_inner()).push((write, sector, count));
    if !write {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (sector as u8).wrapping_add((i / 512) as u8);
        }
    }
    Ok(())
}

/// The endpoint's recorder code (`CapKind::denial_code`).
const ENDPOINT_CODE: u8 = ty::ENDPOINT.denial_code();

/// The badge of partition `n` of [`publish_two`]. No partition has the GUIDs past 1.
pub(crate) fn part(n: u8) -> u32 {
    azos_devif::block::badge_of_guid(&[n + 1; 16])
}

/// The boot disk's two partitions: 0 = LBA 2048 + 4096, 1 = LBA 8192 + 1024.
pub(crate) fn publish_two() {
    partition::reset_for_tests();
    registry::reset_for_tests();
    let none = Partition { start: 0, sectors: 0, mbr_type: 0 };
    let mut parts = [none; MAX_PARTS];
    parts[0] = Partition { start: 2048, sectors: 4096, mbr_type: 0x83 };
    parts[1] = Partition { start: 8192, sectors: 1024, mbr_type: 0x83 };
    let mut guids = [[0; 16]; MAX_PARTS];
    (guids[0], guids[1]) = ([1; 16], [2; 16]);
    let t = Table { scheme: Scheme::Gpt, parts, guids, disk: [7; 16], count: 2 };
    assert!(partition::publish(&t));
    assert_eq!(registry::publish(Disk::Boot, &t), 2);
}

fn scene() {
    publish_two();
    let tid = fresh_tid();
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    DEVICE.lock().unwrap_or_else(|e| e.into_inner()).clear();
    set_cap_deny_recorder(recorder);
    set_blk_probe(Some(probe));
    azos_sched::set_current_user_pt(0xBAD0_0000);
    azos_sched::set_current_task_tid(tid);
}

fn done() {
    set_blk_probe(None);
    partition::reset_for_tests();
    registry::reset_for_tests();
}

fn refusals() -> u32 {
    BLOCK_SCOPE_REFUSALS.load(Ordering::SeqCst)
}

fn block_io(badge: u32, write: bool, sector: u64, buf: &mut [u8]) -> Result<i32, i32> {
    crate::block_host::block_io(badge, write, sector, buf.into())
}

fn run(badge: u32, write: bool, sector: u64, sectors: usize) -> Result<i32, i32> {
    let mut buf = vec![0u8; sectors * 512];
    block_io(badge, write, sector, &mut buf)
}

/// **The stage-0 canary, with RELATIVE sectors.** A write-capable endpoint for
/// partition 0 (LBA 2048 + 4096) names its sectors from 0: it is
/// admitted at relative 0 and relative 4095, and refused at relative 4096 (one
/// past its end), for a run that starts inside and ends outside, for relative
/// 8192 (partition 1's ABSOLUTE start, now just a sector past the end of
/// partition 0) and for an overflowing run; every refusal is recorded (the
/// endpoint kind, the badge, the write bit as asked) and counted, and never
/// reaches the device. "One sector before the start" can no longer be spelled:
/// a relative sector is unsigned.
///
/// **Canary.** Make `partition::resolve` accept every run, or build with
/// `block-scope-canary` (a gate row: `scope` drops the end check): the refusal
/// lines read `Ok`. Delete the `record_cap_denial` call in `block_io`: `seen()`
/// stays empty.
#[test]
fn a_partition_endpoint_writing_one_sector_outside_is_refused_and_recorded() {
    let _g = serial();
    scene();
    let before = refusals();

    assert_eq!(run(part(0), true, 0, 1), Ok(512), "relative first sector");
    assert_eq!(run(part(0), true, 4095, 1), Ok(512), "relative last sector");
    assert_eq!(run(part(0), false, 3000, 4), Ok(2048), "a read inside");
    assert_eq!(seen(), vec![], "an admitted request was recorded");
    let admitted = device().len();
    assert_eq!(admitted, 3);

    for (sector, sectors, what) in [
        (4096u64, 1usize, "one sector past the end"),
        (4095, 2, "a run crossing the end"),
        (8192, 1, "another partition's absolute start"),
        (u64::MAX, 2, "an overflowing run"),
        (2048 + 4095, 1, "the partition's own ABSOLUTE last sector (it is relative 6143)"),
    ] {
        assert_eq!(run(part(0), true, sector, sectors), Err(IO_ERR_PERM), "{what} admitted");
    }
    assert_eq!(run(part(0), false, u64::MAX, 1), Err(IO_ERR_PERM), "a read past the end admitted");

    assert_eq!(refusals() - before, 6, "every refusal is counted");
    let rec = seen();
    assert_eq!(rec.len(), 6, "every refusal is recorded: {rec:?}");
    assert!(rec[..5].iter().all(|&r| r == (ENDPOINT_CODE, part(0), true)), "{rec:?}");
    assert_eq!(rec[5], (ENDPOINT_CODE, part(0), false), "the read refusal must not carry the write bit");
    assert_eq!(device().len(), admitted, "a refused run reached the device");
    done();
}

/// **The kernel adds the partition's start.** The device is handed
/// `start + relative`: partition 0's relative 0 is absolute 2048 and its
/// relative 4095 is 6143; partition 1's relative 5 is 8197, for the run's
/// whole count. This is what the admissions above cannot show by themselves.
///
/// **Canary.** Make `partition::resolve` return `Some(rel)` (drop the
/// `start +`): the first device line reads sector 0.
#[test]
fn an_admitted_relative_sector_reaches_the_device_at_start_plus_relative() {
    let _g = serial();
    scene();
    assert_eq!(run(part(0), true, 0, 1), Ok(512));
    assert_eq!(run(part(0), false, 4095, 1), Ok(512));
    assert_eq!(run(part(1), true, 5, 3), Ok(1536));
    assert_eq!(run(part(1), false, 1023, 1), Ok(512));
    assert_eq!(
        device(),
        vec![(true, 2048, 1), (false, 6143, 1), (true, 8197, 3), (false, 9215, 1)]
    );
    done();
}

/// **The bytes cross the bounce buffer in the right direction.** A read lands
/// what the device produced in the caller's window, sector by sector; a write
/// hands the device what the window held. A failing device is an `Io`, not a
/// success.
///
/// **Canary.** Skip the copy back in the read arm of `block_io`: the window
/// stays zero.
#[test]
fn a_read_fills_the_window_and_a_write_hands_the_device_its_bytes() {
    let _g = serial();
    scene();
    let mut buf = vec![0u8; 1024];
    assert_eq!(block_io(part(0), false, 7, &mut buf), Ok(1024));
    // The probe filled each sector with `absolute sector + index` (2048 + 7).
    let first = (2055u64 as u8, 2056u64 as u8);
    assert!(buf[..512].iter().all(|&b| b == first.0), "first sector");
    assert!(buf[512..].iter().all(|&b| b == first.1), "second sector");

    static GOT: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    fn write_probe(write: bool, _s: u64, _c: u32, buf: &mut [u8]) -> Result<(), BlockError> {
        assert!(write);
        *GOT.lock().unwrap_or_else(|e| e.into_inner()) = buf.to_vec();
        Ok(())
    }
    set_blk_probe(Some(write_probe));
    let mut out = vec![0xC3u8; 512];
    assert_eq!(block_io(part(0), true, 0, &mut out), Ok(512));
    assert_eq!(*GOT.lock().unwrap(), vec![0xC3u8; 512]);

    done();
}

/// A failed run answers why, on a read and on a write, and a failed read leaves the window as it was.
/// `blk-status-collapse-canary` (a gate row): every failure is `Io`.
#[test]
fn a_failed_run_answers_the_status_of_its_failure() {
    let _g = serial();
    scene();
    static WHY: Mutex<BlockError> = Mutex::new(BlockError::Io);
    fn failing(_w: bool, _s: u64, _c: u32, b: &mut [u8]) -> Result<(), BlockError> {
        b.fill(0xEE);
        Err(*WHY.lock().unwrap_or_else(|e| e.into_inner()))
    }
    set_blk_probe(Some(failing));
    for (why, status) in [
        (BlockError::Io, Status::Io),
        (BlockError::PreFlush, Status::Io),
        (BlockError::Medium, Status::Medium),
        (BlockError::DataCheck, Status::DataCheck),
        (BlockError::Timeout, Status::TimedOut),
        (BlockError::Deadline, Status::Deadline),
        (BlockError::NoDevice, Status::NoDevice),
        (BlockError::Unsupported, Status::Unsupported),
        (BlockError::Refused, Status::Refused),
        (BlockError::Invalid, Status::Invalid),
        (BlockError::Range, Status::Invalid),
    ] {
        *WHY.lock().unwrap_or_else(|e| e.into_inner()) = why;
        let want = Err(status.to_syscall_ret() as i32);
        let mut buf = vec![0x11u8; 512];
        assert_eq!(block_io(part(0), false, 0, &mut buf), want, "read: {why:?}");
        assert_eq!(buf, vec![0x11u8; 512], "a failed read changed the window");
        assert_eq!(block_io(part(0), true, 0, &mut buf), want, "write: {why:?}");
    }
    done();
}

/// **A run is whole sectors, and the badge names a partition.** An empty or
/// ragged length and a badge that is a number (0, the whole medium's in no row, or a
/// partition's place) are `Invalid` and reach neither the device nor the recorder. The
/// installer's badge names no disk until a person opens one.
#[test]
fn a_ragged_run_or_a_bad_badge_is_refused_before_the_device() {
    let _g = serial();
    scene();
    let einval = Status::Invalid.to_syscall_ret() as i32;
    let mut b = vec![0u8; 1024];
    for len in [0usize, 1, 511, 513, 1000] {
        assert_eq!(block_io(part(0), false, 0, &mut b[..len]), Err(einval), "len {len}");
    }
    for badge in [0u32, 2, 17, 1 << 31] {
        assert_eq!(block_io(badge, false, 0, &mut b[..512]), Err(einval), "badge {badge}");
    }
    assert_eq!(device(), vec![]);
    assert_eq!(seen(), vec![]);
    assert_eq!(block_io(azos_devif::block::INSTALL_TARGET, false, 0, &mut b[..512]), Err(IO_ERR_PERM));
    assert_eq!(device(), vec![], "the disk nobody opened was read");
    done();
}

/// **`sectors` is the partition's length, and a read-class question.** A badge that
/// is a number is `BAD_ARGUMENT`; a partition no disk has is `NOT_READY`;
/// without `READ` the call is `DENIED`.
///
/// Canary `block-sectors-unopened-canary`: an unopened disk answers `BAD_ARGUMENT`.
#[test]
fn sectors_requires_a_ready_partition() {
    let _g = serial();
    scene();
    let who = |badge, rights| BlockServer(Caller { tid: azos_sched::current_task_tid(), badge, rights, ep: 0 });
    assert_eq!(who(part(0), CapPerms::READ).sectors().value, 4096);
    assert_eq!(who(part(1), CapPerms::RW).sectors().value, 1024);
    assert_eq!(who(0, CapPerms::READ).sectors().code, outcome::BAD_ARGUMENT);
    assert_eq!(who(2, CapPerms::READ).sectors().code, outcome::BAD_ARGUMENT);
    assert_eq!(who(azos_devif::block::INSTALL_TARGET, CapPerms::READ).sectors().code, outcome::NOT_READY, "no disk is open");
    assert_eq!(who(part(2), CapPerms::READ).sectors().code, outcome::NOT_READY, "on no disk");
    assert_eq!(who(part(0), CapPerms::WRITE).sectors().code, outcome::DENIED, "a read op needs READ");
    assert_eq!(who(part(0), CapPerms::NONE).sectors().code, outcome::DENIED);
    done();
}

/// What an installer asks is asked of its own endpoint: a partition's is `UNSUPPORTED`, whatever rights it has.
///
/// Canary `installer-any-partition-canary`: any endpoint is answered.
#[test]
fn a_partition_answers_no_installer() {
    let _g = serial();
    scene();
    let held = || BlockServer(Caller { tid: azos_sched::current_task_tid(), badge: part(0), rights: CapPerms::RW, ep: 0 });
    let codes = [held().used(0).code, held().blank(0).code, held().asked().code, held().installed().code, held().erase(0).code, held().ask(0).code];
    assert_eq!(codes, [outcome::UNSUPPORTED; 6]);
    done();
}

/// An entry goes to the disk its partition is on. A capability of a disk that is not there reaches no device.
/// Mutation: pass `Disk::Boot` to `read_raw` in `block_io` (the boot disk is read in the place of the data disk).
#[test]
fn an_entry_reaches_the_disk_of_its_partition() {
    use azos_drv_block::blkdev::take_disks;
    let _g = serial();
    scene();
    let guid = [9u8; 16];
    let mut t = Table { scheme: Scheme::Gpt, parts: [Partition { start: 0, sectors: 0, mbr_type: 0 }; MAX_PARTS], guids: [[0; 16]; MAX_PARTS], disk: [7; 16], count: 1 };
    (t.parts[0], t.guids[0]) = (Partition { start: 64, sectors: 8, mbr_type: 0 }, guid);
    let there = Disk::Data(Life { n: 0, life: 1 });
    assert_eq!(registry::publish(there, &t), 1);
    let badge = azos_devif::block::badge_of_guid(&guid);
    take_disks();
    assert_eq!(run(badge, true, 7, 1), Ok(512));
    assert_eq!(run(badge, false, 0, 2), Ok(1024));
    assert_eq!(run(part(0), false, 0, 1), Ok(512));
    assert_eq!(take_disks(), [there, there, Disk::Boot]);
    assert_eq!(device(), vec![(true, 71, 1), (false, 64, 2), (false, 2048, 1)]);
    assert_eq!(run(badge, false, 8, 1), Err(IO_ERR_PERM), "past its end");
    registry::withdraw(there);
    assert_eq!(run(badge, false, 0, 1), Err(Status::NoDevice.to_syscall_ret() as i32));
    assert!(take_disks().is_empty(), "a request went to a disk that is gone");
    done();
}

/// What each value of the choice `BLK_INSTALL_USED` lets an installer do to a disk with data, and what the person is asked.
// covers: CONFIG_BLK_INSTALL_USED_SEPARATE test
// covers: CONFIG_BLK_INSTALL_USED_ONE_YES test
// covers: CONFIG_BLK_INSTALL_USED_NEVER test
#[test]
fn each_used_rule_counts() {
    use azos_devif::block::{ASKED_ERASED, ASKED_NOTHING, ASKED_OPEN, INSTALL_TARGET};
    use azos_drv_api::block::{DiskId, DiskName, DiskPath};
    use azos_drv_block::data_disks::arm_blank;
    use azos_drv_block::install::{self, set_used_rule_for_tests, Blank, UsedRule};
    let _g = serial();
    scene();
    static SHOWN: Mutex<Option<Blank>> = Mutex::new(None);
    fn show(b: &Blank) -> Result<(), u32> {
        *SHOWN.lock().unwrap_or_else(|e| e.into_inner()) = Some(*b);
        Ok(())
    }
    crate::block_host::set_install_hooks(show, || (), |_, _| (), |_, _| ());
    let mut rw = BlockServer(Caller { tid: azos_sched::current_task_tid(), badge: INSTALL_TARGET, rights: CapPerms::RW, ep: 0 });
    let name = DiskName { path: DiskPath::Pci { function: 0x118, port: Some(2) }, id: DiskId::serial(b"WD-1234             ").unwrap() };
    let used = Blank { name, sectors: 5000, block_shift: 9, used: true, opens: false, question: 0 };
    // `(ask, erase)`: the outcome, what was shown as (used, opens), and what a yes comes to.
    type Went = (u32, Option<(bool, bool)>, u32);
    let refused: Went = (outcome::REFUSED, None, ASKED_NOTHING);
    let erased: Went = (outcome::OK, Some((true, false)), ASKED_ERASED);
    let both: Went = (outcome::OK, Some((true, true)), ASKED_OPEN);
    for (rule, want) in [(UsedRule::Separate, [refused, erased]), (UsedRule::OneYes, [both, erased]), (UsedRule::Never, [refused, refused])] {
        let went = [false, true].map(|erase| {
            install::reset_for_tests();
            set_used_rule_for_tests(rule);
            *SHOWN.lock().unwrap() = None;
            arm_blank(Some((used, 2)));
            let code = if erase { rw.erase(install::number(&name).unwrap()) } else { rw.ask(install::number(&name).unwrap()) }.code;
            assert_eq!(run(INSTALL_TARGET, true, 0, 1), Err(IO_ERR_PERM), "{rule:?}: written before the answer");
            let shown = *SHOWN.lock().unwrap();
            install::answer(shown.map_or(0, |b| b.question), true, u64::MAX);
            let came_to = rw.asked().value;
            assert_eq!(run(INSTALL_TARGET, true, 0, 1).is_ok(), came_to == ASKED_OPEN, "{rule:?}");
            // Open means blank: the data went before the installer's first write.
            assert_eq!(rw.used(0).code == outcome::OK, came_to == ASKED_NOTHING, "{rule:?}");
            (code, shown.map(|b| (b.used, b.opens)), came_to)
        });
        assert_eq!(went, want, "{rule:?}");
    }
    // An empty disk is asked for in the same way under each.
    for rule in [UsedRule::Separate, UsedRule::OneYes, UsedRule::Never] {
        install::reset_for_tests();
        set_used_rule_for_tests(rule);
        arm_blank(Some((Blank { used: false, ..used }, 2)));
        assert_eq!((rw.erase(install::number(&name).unwrap()).code, rw.ask(install::number(&name).unwrap()).code), (outcome::NO_RESOURCE, outcome::OK), "{rule:?}");
    }
    arm_blank(None);
    install::reset_for_tests();
    done();
}

/// An erase the disk does by itself: how far it is goes to whoever asked, who asks again until it is over. Another disk is not asked for meanwhile, and it ends
/// with the task that asked.
/// Mutants `erase-part-unsaid`, `erase-whole-unsaid`.
#[test]
fn erase_progress_reaches_asker() {
    use azos_devif::block::{asked_part, asked_state, ASKED_ERASED, ASKED_ERASING, ASKED_NOTHING, ASKED_WHOLE, INSTALL_TARGET};
    use azos_drv_api::block::{DiskId, DiskName, DiskPath};
    use azos_drv_block::data_disks::{arm_blank, arm_turns};
    use azos_drv_block::install::{self, Blank, Erase};
    let _g = serial();
    scene();
    install::reset_for_tests();
    static SHOWN: AtomicU32 = AtomicU32::new(0);
    static ENDED: Mutex<Vec<Erase>> = Mutex::new(Vec::new());
    ENDED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    fn show(b: &Blank) -> Result<(), u32> {
        SHOWN.store(b.question, Ordering::SeqCst);
        Ok(())
    }
    crate::block_host::set_install_hooks(show, || (), |_, how| ENDED.lock().unwrap().push(how), |_, _| ());
    let me = azos_sched::current_task_tid();
    let mut rw = BlockServer(Caller { tid: me, badge: INSTALL_TARGET, rights: CapPerms::RW, ep: 0 });
    let name = DiskName { path: DiskPath::Pci { function: 0x118, port: Some(2) }, id: DiskId::serial(b"WD-1234             ").unwrap() };
    arm_blank(Some((Blank { name, sectors: 5000, block_shift: 9, used: true, opens: false, question: 0 }, 2)));

    let yes = |rw: &mut BlockServer| {
        assert_eq!(rw.erase(install::number(&name).unwrap()).code, outcome::OK);
        install::answer(SHOWN.load(Ordering::SeqCst), true, u64::MAX);
    };
    let by_record = (rw.erase(name.record_id()).code, rw.ask(name.record_id()).code);
    assert_eq!(by_record, (outcome::NO_RESOURCE, outcome::NO_RESOURCE), "the number in the records asks for no disk");
    arm_turns(&[0x8000, 0]);
    yes(&mut rw);
    for part in [0, 0x8000] {
        let now = rw.asked().value;
        assert_eq!((asked_state(now), asked_part(now)), (ASKED_ERASING, part));
        assert_eq!((rw.erase(install::number(&name).unwrap()).code, run(INSTALL_TARGET, true, 0, 1)), (outcome::BUSY, Err(IO_ERR_PERM)));
    }
    assert!(ENDED.lock().unwrap().is_empty());
    assert_eq!((rw.asked().value, rw.asked().value), (ASKED_ERASED | ASKED_WHOLE, ASKED_ERASED | ASKED_WHOLE));
    assert_eq!(*ENDED.lock().unwrap(), [Erase::Whole], "said once");

    arm_blank(Some((Blank { name, sectors: 5000, block_shift: 9, used: true, opens: false, question: 0 }, 2)));
    arm_turns(&[7]);
    yes(&mut rw);
    assert_eq!(rw.asked().value, ASKED_ERASING | 7 << 16);
    crate::handlers::task_exit(me);
    assert_eq!(rw.asked().value, ASKED_NOTHING);
    arm_turns(&[]);
    arm_blank(None);
    install::reset_for_tests();
    done();
}

/// The installer's ops: the right alone reaches no sector. The disk opens on the kernel's word that a person said yes, the ring then
/// writes all of it, and it closes when its partitions are named.
/// Canary `install-open-outlives-holder-canary` (the disk is open to the next holder).
/// Mutations: answer `Ok` from `window` without looking at the phase (the write before the answer lands); drop the badge test in
/// `installer` (a partition's holder lists the blank disks); drop the call of `opened` in `asked` (a swapped disk is not said); drop `install::answer(false)` after a `show` that failed (`asked` waits for ever).
// covers: CONFIG_BLK_INSTALL_TARGET test
#[test]
fn installer_waits_for_yes() {
    use azos_devif::block::{ASKED_ERASED, ASKED_NOTHING, ASKED_NOT_DONE, ASKED_OPEN, ASKED_REFUSED, ASKED_WAITING, BLANK_ID_SERIAL, INSTALL_TARGET};
    use azos_drv_api::block::{DiskId, DiskName, DiskPath};
    use azos_drv_block::blkdev::take_disks;
    use azos_drv_block::data_disks::arm_blank;
    use azos_drv_block::install::{self, Blank, Erase};
    use std::sync::atomic::AtomicBool;
    let _g = serial();
    scene();
    install::reset_for_tests();
    static CAN_SHOW: AtomicBool = AtomicBool::new(false);
    static SHOWN: Mutex<Option<Blank>> = Mutex::new(None);
    fn show(b: &Blank) -> Result<(), u32> {
        *SHOWN.lock().unwrap_or_else(|e| e.into_inner()) = Some(*b);
        CAN_SHOW.load(Ordering::SeqCst).then_some(()).ok_or(outcome::NOT_READY)
    }
    static ERASED: Mutex<Vec<(u64, Erase)>> = Mutex::new(Vec::new());
    ERASED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    static OPENED: Mutex<Vec<(u64, bool)>> = Mutex::new(Vec::new());
    OPENED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    crate::block_host::set_install_hooks(show, || (), |name, how| ERASED.lock().unwrap().push((install::number(name).unwrap(), how)), |name, open| OPENED.lock().unwrap().push((install::number(name).unwrap(), open)));
    let who = |badge, rights| BlockServer(Caller { tid: azos_sched::current_task_tid(), badge, rights, ep: 0 });
    let mut rw = who(INSTALL_TARGET, CapPerms::RW);
    let disk = Blank {
        name: DiskName { path: DiskPath::Pci { function: 0x118, port: Some(2) }, id: DiskId::serial(b"WD-1234             ").unwrap() },
        sectors: 5000,
        block_shift: 12,
        used: false,
        opens: false,
        question: 0,
    };
    let number = || SHOWN.lock().unwrap().map_or(0, |b| b.question);
    assert_eq!(rw.blank(0).code, outcome::NO_RESOURCE);
    arm_blank(Some((disk, 2)));
    // No number for it before there is a seed: another would do for a disk made to have it.
    install::forget_key_for_tests();
    install::set_draw(|_| false);
    assert_eq!((rw.blank(0).code, rw.ask(disk.name.digest(&[0; 2])).code), (outcome::NOT_READY, outcome::NO_RESOURCE));
    install::set_draw(|b| {
        b.fill(7);
        true
    });
    let seen_as = rw.blank(0).value;
    assert_eq!(seen_as.name, disk.name.digest(&[0x0707_0707_0707_0707; 2]), "the key of this boot is not in it");
    assert_eq!((seen_as.name, seen_as.id_kind, &seen_as.id[..seen_as.id_len as usize], seen_as.sectors, seen_as.block_shift), (install::number(&disk.name).unwrap(), BLANK_ID_SERIAL, &b"WD-1234"[..], 5000, 12));
    assert_eq!((rw.blank(1).code, rw.ask(seen_as.name ^ 1).code), (outcome::NO_RESOURCE, outcome::NO_RESOURCE));

    // The right is this badge's, and each half of it is asked for.
    assert_eq!((who(part(0), CapPerms::RW).blank(0).code, who(part(0), CapPerms::RW).ask(seen_as.name).code), (outcome::UNSUPPORTED, outcome::UNSUPPORTED));
    assert_eq!(who(INSTALL_TARGET, CapPerms::READ).ask(seen_as.name).code, outcome::DENIED);
    assert_eq!(who(INSTALL_TARGET, CapPerms::READ).installed().code, outcome::DENIED);

    take_disks();
    assert_eq!(run(INSTALL_TARGET, true, 0, 1), Err(IO_ERR_PERM));
    assert_eq!((rw.asked().value, rw.ask(seen_as.name).code, rw.asked().value), (ASKED_NOTHING, outcome::NOT_READY, ASKED_REFUSED), "no screen");
    CAN_SHOW.store(true, Ordering::SeqCst);
    assert_eq!((rw.ask(seen_as.name).code, rw.asked().value, rw.ask(seen_as.name).code), (outcome::OK, ASKED_WAITING, outcome::BUSY));
    assert_eq!(SHOWN.lock().unwrap().map(|b| b.name), Some(disk.name), "the person saw another disk");
    assert_eq!((run(INSTALL_TARGET, true, 0, 1), rw.sectors().code, rw.installed().code), (Err(IO_ERR_PERM), outcome::NOT_READY, outcome::NOT_READY));
    assert!(take_disks().is_empty(), "written before the answer");

    install::answer(number() - 1, true, u64::MAX);
    assert_eq!(rw.asked().value, ASKED_WAITING, "a yes to an earlier question");
    install::answer(number(), true, u64::MAX);
    assert_eq!(run(INSTALL_TARGET, true, 0, 1), Err(IO_ERR_PERM), "written before the disk was looked at again");
    assert_eq!((rw.asked().value, rw.sectors().value), (ASKED_OPEN, 5000));
    assert_eq!(*OPENED.lock().unwrap(), [(seen_as.name, true)]);
    assert_eq!((run(INSTALL_TARGET, true, 4999, 1), run(INSTALL_TARGET, true, 4999, 2)), (Ok(512), Err(IO_ERR_PERM)));
    assert_eq!(take_disks(), [Disk::Data(azos_drv_block::data_disks::BLANK_DISK)]);
    assert_eq!((rw.installed().value, rw.asked().value, run(INSTALL_TARGET, true, 0, 1)), (2, ASKED_NOTHING, Err(IO_ERR_PERM)));

    // By the time they said yes it is another disk, or something is written on it: it stays closed, and whoever asked and the person are told.
    for now in [Blank { sectors: 6000, ..disk }, Blank { used: true, ..disk }] {
        arm_blank(Some((disk, 2)));
        OPENED.lock().unwrap().clear();
        assert_eq!(rw.ask(seen_as.name).code, outcome::OK);
        install::answer(number(), true, u64::MAX);
        arm_blank(Some((now, 2)));
        assert_eq!((rw.asked().value, run(INSTALL_TARGET, true, 0, 1)), (ASKED_NOT_DONE, Err(IO_ERR_PERM)));
        assert_eq!(*OPENED.lock().unwrap(), [(seen_as.name, false)]);
    }
    arm_blank(Some((disk, 2)));

    // The time of the question is over before the one that asked comes for the yes.
    OPENED.lock().unwrap().clear();
    assert_eq!(rw.ask(seen_as.name).code, outcome::OK);
    install::answer(number(), true, 0);
    assert_eq!((rw.asked().value, run(INSTALL_TARGET, true, 0, 1)), (ASKED_NOT_DONE, Err(IO_ERR_PERM)));
    assert_eq!(*OPENED.lock().unwrap(), [(seen_as.name, false)]);

    // What was opened, or only asked, ends with the task that asked: whoever has the right after it asks again.
    let me = azos_sched::current_task_tid();
    for open in [true, false] {
        assert_eq!(rw.ask(seen_as.name).code, outcome::OK);
        install::answer(if open { number() } else { 0 }, true, u64::MAX);
        crate::handlers::task_exit(me + 1);
        assert_eq!(rw.asked().value, if open { ASKED_OPEN } else { ASKED_WAITING }, "another task ended");
        crate::handlers::task_exit(me);
        assert_eq!((rw.asked().value, run(INSTALL_TARGET, true, 0, 1)), (ASKED_NOTHING, Err(IO_ERR_PERM)));
    }

    // A used disk is not opened. It is erased on a yes of its own, and asked for again.
    arm_blank(Some((Blank { used: true, ..disk }, 2)));
    assert_eq!((rw.blank(0).code, rw.used(0).value.name), (outcome::NO_RESOURCE, seen_as.name));
    assert_eq!((rw.ask(seen_as.name).code, rw.erase(seen_as.name).code), (outcome::REFUSED, outcome::OK));
    assert!(SHOWN.lock().unwrap().is_some_and(|b| b.used), "the person was not told");
    install::answer(number(), true, u64::MAX);
    let mut other = BlockServer(Caller { tid: me + 1, badge: INSTALL_TARGET, rights: CapPerms::RW, ep: 0 });
    assert_eq!((other.asked().value, ERASED.lock().unwrap().len()), (ASKED_WAITING, 0), "erased by a task that did not ask");
    assert_eq!((rw.asked().value, run(INSTALL_TARGET, true, 0, 1)), (ASKED_ERASED, Err(IO_ERR_PERM)), "one yes was enough to write");
    assert_eq!(*ERASED.lock().unwrap(), [(seen_as.name, Erase::Edges)]);
    assert_eq!((rw.erase(seen_as.name).code, rw.ask(seen_as.name).code), (outcome::NO_RESOURCE, outcome::OK));
    install::answer(number(), false, u64::MAX);
    arm_blank(None);
    install::reset_for_tests();
    done();
}
