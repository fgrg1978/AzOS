// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! The disks bound to the request layer: the boot disk and the data disks by GUID, a blank disk and its erase, the partition the loader names.

use super::*;

/// The only test that binds the global queue. `write_run` puts one flush ahead of the data.
#[test]
fn blkdev_over_a_bound_device_is_the_synchronous_facade_of_the_queue() {
    let hw: &'static Fake = Box::leak(Box::new(Fake::new(256, 8, 3)));
    assert!(crate::queue::bound().is_none());
    assert_eq!(crate::queue::bind(crate::queue::Bound::Host(hw)), Ok(()));
    // No owner source registered yet: the kernel's.
    assert_eq!(crate::blkdev::init(), Ok(()));
    assert_eq!(crate::blkdev::capacity_sectors(), 256);
    let data = pattern(30, 20, 8);
    crate::blkdev::write(30, 20, &data).unwrap();
    let mut back = vec![0u8; 20 * SECTOR];
    crate::blkdev::read(30, 20, &mut back).unwrap();
    assert_eq!(back, data);
    // One sector of a 4 KiB disk goes through the block that holds it.
    hw.block_shift.store(12, Ordering::SeqCst);
    let mut one = [0u8; SECTOR];
    crate::blkdev::read(33, 1, &mut one).unwrap();
    assert_eq!(one[..], data[3 * SECTOR..4 * SECTOR]);
    let last = hw.log().last().unwrap().clone();
    assert_eq!((crate::blkdev::block_shift(), last.lba, last.sectors), (12, 32, 8));
    crate::blkdev::write(33, 1, &one).unwrap();
    assert_eq!(hw.medium(30, 20), data);
    for (write, sector, count) in [(true, 32, 8), (true, 33, 1), (false, 33, 1)] {
        let mut b = [0u8; 8 * SECTOR];
        // SAFETY: refused, so nothing keeps `b`.
        let r = unsafe { crate::blkdev::submit_raw(crate::registry::Disk::Boot, 7, write, sector, count, b.as_mut_ptr(), 0) };
        assert_eq!(r.err(), Some(crate::blkdev::Unqueued::Never), "queued without a claim or a whole block: {write} {sector}+{count}");
    }
    hw.block_shift.store(9, Ordering::SeqCst);
    // A source that answers "no Domain" is the kernel too. One that names a Domain is used.
    crate::blkdev::set_owner_source(|| 0);
    crate::blkdev::read(30, 1, &mut back[..SECTOR]).unwrap();
    crate::blkdev::set_owner_source(|| 0x0002_0007);
    crate::blkdev::read(30, 1, &mut back[..SECTOR]).unwrap();
    assert_eq!(hw.durable(30, 20), vec![0u8; 20 * SECTOR], "a plain write is not durable until flushed");
    // The epoch rule in one call: one flush, then the data.
    let before = hw.events().len();
    crate::blkdev::write_run(100, 8, &pattern(100, 8, 1), true, false).unwrap();
    let ev: Vec<Ev> = hw.events()[before..].to_vec();
    assert_eq!(ev, vec![Ev::Start(HwOp::Flush), Ev::Done(HwOp::Flush), Ev::Start(HwOp::Write), Ev::Done(HwOp::Write)]);
    assert_eq!(hw.durable(30, 20), data, "the flush ahead of the run made the earlier write durable");
    assert_eq!(hw.durable(100, 8), vec![0u8; 8 * SECTOR], "the run itself is only cached");
    assert_eq!(crate::blkdev::flush(), Ok(()));
    assert_eq!(hw.durable(100, 8), pattern(100, 8, 1));
    *hw.flush_status.lock().unwrap() = HwStatus::Unsupported;
    assert_eq!(crate::blkdev::flush(), Err(azos_drv_api::block::FlushError::Unsupported));
    *hw.flush_status.lock().unwrap() = HwStatus::Io;
    assert_eq!(crate::blkdev::flush(), Err(azos_drv_api::block::FlushError::Io));
    let r = crate::blkdev::write_run(100, 8, &pattern(100, 8, 1), true, false);
    assert_eq!(r, Err(azos_drv_api::block::BlockError::PreFlush), "a failed flush: no write");
    *hw.flush_status.lock().unwrap() = HwStatus::Ok;
    // PREFLUSH + FUA, durable at once, on a device whose FUA is native (BLK_FUA is on in this configuration).
    assert_eq!(crate::blkdev::fua_commit(), azos_limits::BLK_FUA);
    if azos_limits::BLK_FUA {
        let before = hw.events().len();
        crate::blkdev::write_run(110, 4, &pattern(110, 4, 5), true, true).unwrap();
        let ev: Vec<Ev> = hw.events()[before..].to_vec();
        assert_eq!(ev, vec![Ev::Start(HwOp::Flush), Ev::Done(HwOp::Flush), Ev::Start(HwOp::Write), Ev::Done(HwOp::Write)]);
        assert!(hw.log().last().unwrap().fua);
        assert_eq!(hw.durable(110, 4), pattern(110, 4, 5), "FUA: stable when the call returns");
    }
    if crate::blkdev::DISCARD {
        crate::blkdev::discard(&[(30, 4), (40, 4)]).unwrap();
        assert_eq!(hw.medium(30, 4), vec![0u8; 4 * SECTOR]);
        *hw.discard_status.lock().unwrap() = HwStatus::Unsupported;
        assert_eq!(crate::blkdev::discard(&[(30, 4)]), Err(crate::blkdev::DiscardError::Unsupported));
        *hw.discard_status.lock().unwrap() = HwStatus::Io;
        assert_eq!(crate::blkdev::discard(&[(30, 4)]), Err(crate::blkdev::DiscardError::Io));
        assert_eq!(crate::blkdev::discard(&[]), Ok(()));
        *hw.discard_status.lock().unwrap() = HwStatus::Ok;
        // Canary: `Queued` ignores `req.sector` of a discard, so sectors 0..4 are zeroed and 10..14 are not.
        crate::blkdev::write(0, 4, &pattern(0, 4, 3)).unwrap();
        crate::blkdev::write(10, 4, &pattern(10, 4, 4)).unwrap();
        let mut part = azos_drv_api::block::Part::new(crate::blkdev::Boot::observed(), 10, 20).unwrap();
        azos_drv_api::block::BlockDev::discard(&mut part, &[(0, 4)]).unwrap();
        assert_eq!(hw.medium(10, 4), vec![0u8; 4 * SECTOR], "the partition's sectors are discarded");
        assert_eq!(hw.medium(0, 4), pattern(0, 4, 3), "the disk's first sectors are not");
    }
    // BLK_DISCARD off refuses every discard behind the facade, and none reaches the hardware queue.
    if !crate::blkdev::DISCARD {
        let before = hw.events().len();
        let mut part = azos_drv_api::block::Part::new(crate::blkdev::Boot::observed(), 10, 20).unwrap();
        assert_eq!(
            azos_drv_api::block::BlockDev::discard(&mut part, &[(0, 4)]),
            Err(azos_drv_api::block::BlockError::Unsupported)
        );
        assert_eq!(hw.events().len(), before, "no discard command was started");
    }
    assert!(crate::blkdev::write(300, 1, &[0u8; SECTOR]).is_err(), "past the medium");
    use azos_drv_api::block::BlockError;
    assert_eq!(crate::blkdev::read_raw(crate::registry::Disk::Boot, 300, 1, &mut [0u8; SECTOR]), Err(BlockError::Invalid));
    hw.fail_read_medium.store(true, Ordering::SeqCst);
    assert_eq!(crate::blkdev::read_raw(crate::registry::Disk::Boot, 30, 1, &mut [0u8; SECTOR]), Err(BlockError::Medium));
    hw.fail_read_medium.store(true, Ordering::SeqCst);
    assert!(crate::blkdev::read(30, 20, &mut back).is_err(), "a failed read reaches the caller");
    let mut sector = [0u8; SECTOR];
    // SAFETY: `sector` is one sector and outlives the ticket, which is collected below.
    let t = unsafe { crate::blkdev::submit_raw(crate::registry::Disk::Boot, 7, false, 40, 1, sector.as_mut_ptr(), 0) }.expect("a free slot");
    hw.fail_read_medium.store(true, Ordering::SeqCst);
    assert_eq!(crate::blkdev::wait_raw(t), Err(BlockError::Medium), "the queued form keeps the status");
    // A hart's queue with no free slot says so, and takes a request again once one is collected.
    let raw = |b: &mut [u8; SECTOR]| {
        // SAFETY: as above.
        unsafe { crate::blkdev::submit_raw(crate::registry::Disk::Boot, 7, false, 40, 1, b.as_mut_ptr(), 0) }
    };
    let mut bufs = vec![[0u8; SECTOR]; 256];
    let mut tickets = Vec::new();
    let why = bufs.iter_mut().find_map(|b| raw(b).map(|t| tickets.push(t)).err());
    assert_eq!(why, Some(crate::blkdev::Unqueued::Full));
    assert!(!crate::blkdev::raw_has_room(crate::registry::Disk::Boot));
    assert_eq!(crate::blkdev::wait_raw(tickets.remove(0)), Ok(()));
    assert!(crate::blkdev::raw_has_room(crate::registry::Disk::Boot));
    tickets.push(raw(&mut sector).expect("the slot that was collected"));
    for t in tickets {
        assert_eq!(crate::blkdev::wait_raw(t), Ok(()));
    }
    // A start-by time already behind, and one far ahead.
    for (start_by, want) in [(1, Err(BlockError::Deadline)), (u64::MAX, Ok(()))] {
        let starts = hw.starts.load(Ordering::SeqCst);
        // SAFETY: as above.
        let t = unsafe { crate::blkdev::submit_raw(crate::registry::Disk::Boot, 7, false, 40, 1, sector.as_mut_ptr(), start_by) }.expect("a free slot");
        assert_eq!(crate::blkdev::wait_raw(t), want);
        assert_eq!(hw.starts.load(Ordering::SeqCst) - starts, want.is_ok() as usize, "start by {start_by}");
    }

    // A real-time task is refused before any request or class exists, in every build. Canary: skip `rt_io_check` in an entry and its count and its error stay behind.
    static REFUSE: AtomicBool = AtomicBool::new(false);
    static ASKED: Mutex<Vec<(u8, u64)>> = Mutex::new(Vec::new());
    crate::blkdev::set_rt_io_refusal(|op, sector| {
        ASKED.lock().unwrap().push((op, sector));
        REFUSE.load(Ordering::SeqCst)
    });
    set_serving_record(true);
    crate::blkdev::set_owner_source(|| 0);
    let entries: [(&dyn Fn() -> bool, u8); 6] = [
        (&|| crate::blkdev::read(30, 1, &mut [0u8; SECTOR]).is_err(), crate::blkdev::RT_OP_READ),
        (&|| crate::blkdev::read_quiet(30, 1, &mut [0u8; SECTOR]).is_err(), crate::blkdev::RT_OP_READ),
        (&|| crate::blkdev::write(30, 1, &[0u8; SECTOR]).is_err(), crate::blkdev::RT_OP_WRITE),
        (&|| crate::blkdev::write_quiet(30, 1, &[0u8; SECTOR]).is_err(), crate::blkdev::RT_OP_WRITE),
        (&|| crate::blkdev::write_run(30, 1, &[0u8; SECTOR], false, false).is_err(), crate::blkdev::RT_OP_WRITE),
        (&|| crate::blkdev::flush().is_err(), crate::blkdev::RT_OP_FLUSH),
    ];
    for (n, (entry, op)) in entries.iter().enumerate() {
        REFUSE.store(false, Ordering::SeqCst);
        assert!(!entry(), "facade entry {n} fails when nobody is refused");
        REFUSE.store(true, Ordering::SeqCst);
        let (events, refused, asked) = (hw.events().len(), crate::blkdev::rt_io_refused(), ASKED.lock().unwrap().len());
        assert!(entry(), "facade entry {n} did not run the RT check");
        assert_eq!(crate::blkdev::rt_io_refused(), refused + 1, "entry {n}: the refusal is counted");
        assert_eq!(hw.events().len(), events, "entry {n}: a refused task starts no command");
        assert_eq!(ASKED.lock().unwrap()[asked], (*op, 30 * (*op != crate::blkdev::RT_OP_FLUSH) as u64), "entry {n}: the hook is told the op and sector");
    }
    let mut part = azos_drv_api::block::Part::new(crate::blkdev::Boot::observed(), 10, 20).unwrap();
    assert_eq!(azos_drv_api::block::BlockDev::read(&mut part, 0, &mut [0u8; SECTOR]), Err(azos_drv_api::block::BlockError::Refused));
    let mut raw = [0u8; SECTOR];
    // SAFETY: `raw` is one sector and outlives the ticket, which is collected below.
    if let Ok(t) = unsafe { crate::blkdev::submit_raw(crate::registry::Disk::Boot, 7, false, 40, 1, raw.as_mut_ptr(), 0) } {
        assert_eq!(crate::blkdev::wait_raw(t), Err(azos_drv_api::block::BlockError::Refused), "the wait of a refused task fails");
        assert_eq!(ASKED.lock().unwrap().last().unwrap().0, crate::blkdev::RT_OP_WAIT);
        REFUSE.store(false, Ordering::SeqCst);
        crate::blkdev::wait_raw(t).unwrap();
    }
    REFUSE.store(false, Ordering::SeqCst);
    set_serving_record(false);
    data_disks_are_reached_by_guid_and_die_alone();
    the_disk_the_loader_booted_from_is_the_only_one_taken(hw);
}

/// The first three sectors of a disk of 256: a GPT of one entry, sectors 40 to 99, with this GUID. Header on sector 1, its array on sector 2.
fn gpt_of(guid: &[u8; 16]) -> Vec<u8> {
    use azos_drv_api::partition::crc32_update;
    let mut gpt = vec![0u8; 3 * SECTOR];
    gpt[446 + 4] = 0xEE;
    gpt[510..512].copy_from_slice(&[0x55, 0xAA]);
    let e = 2 * SECTOR;
    gpt[e..e + 16].fill(0x11);
    gpt[e + 16..e + 32].copy_from_slice(guid);
    gpt[e + 32..e + 40].copy_from_slice(&40u64.to_le_bytes());
    gpt[e + 40..e + 48].copy_from_slice(&99u64.to_le_bytes());
    let crc = crc32_update(0, &gpt[e..e + 128]);
    let h = &mut gpt[SECTOR..2 * SECTOR];
    h[..8].copy_from_slice(b"EFI PART");
    h[12..16].copy_from_slice(&92u32.to_le_bytes());
    for (at, v) in [(24, 1u64), (32, 255), (40, 34), (48, 200), (72, 2)] {
        h[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }
    for (at, v) in [(80, 1u32), (84, 128), (88, crc)] {
        h[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    let crc = crc32_update(0, &h[..92]);
    h[16..20].copy_from_slice(&crc.to_le_bytes());
    gpt
}

/// A disk with that table on it.
fn disk_with(guid: &[u8; 16]) -> &'static Fake {
    let hw: &'static Fake = Box::leak(Box::new(Fake::new(256, 8, 3)));
    {
        let mut g = hw.inner.lock().unwrap();
        let gpt = gpt_of(guid);
        g.cache[..gpt.len()].copy_from_slice(&gpt);
    }
    hw
}

/// Part of the test below, which owns the hooks of `blkdev`. Two data disks: each partition is reached by its own GUID, one that dies takes only its own names with it, and its place
/// is free once the last request to it was collected.
/// Canaries: `data-disk-shared-queue-canary` (the live disk answers `NoDevice` with the dead one), `data-disk-any-life-canary` (a volume follows the place to the next disk). Mutation: `free` without `idle`
/// (the place is given away under a queued request). Mutants `data-disk-next-in-place`, `data-disk-place-in-use`, `data-disk-held-is-full`, `data-disk-waits-for-nobody`.
fn data_disks_are_reached_by_guid_and_die_alone() {
    use crate::blkdev::{raw_max_sectors, read_raw, submit_raw, wait_raw, write_raw, Medium};
    use crate::data_disks::{self, AddError};
    use crate::queue::Bound;
    use crate::registry::{resolve, Disk, Miss, DATA_DISKS};
    use azos_devif::block::badge_of_guid;
    use azos_drv_api::block::{BlockDev, BlockError, BOOT_DISK};
    if DATA_DISKS < 2 {
        return;
    }
    let (a, b) = ([0xA1u8; 16], [0xB2u8; 16]);
    let (one, two) = (disk_with(&a), disk_with(&b));
    // No table, no name: not driven.
    let blank: &'static Fake = Box::leak(Box::new(Fake::new(256, 8, 3)));
    assert_eq!(data_disks::add(Bound::Host(blank)), Err(AddError::Nameless));
    // Found in the other order than their names.
    data_disks::add(Bound::Host(two)).unwrap();
    data_disks::add(Bound::Host(one)).unwrap();
    let at = |g: &[u8; 16], rel| resolve(badge_of_guid(g), rel, 1);
    let (disk_a, lba) = at(&a, 3).unwrap();
    assert_eq!(lba, 43);
    let (disk_b, _) = at(&b, 3).unwrap();
    assert_ne!(disk_a, disk_b);
    write_raw(disk_a, lba, 1, &pattern(lba, 1, 5)).unwrap();
    assert_eq!(one.medium(lba, 1), pattern(lba, 1, 5));
    assert_eq!(two.medium(lba, 1), vec![0; SECTOR], "the write went to another disk");

    assert!(data_disks::flush_all());
    assert!([one, two].iter().all(|d| d.last_call.load(Ordering::SeqCst)), "a disk may hold the power-off up");
    assert_eq!(one.durable(lba, 1), pattern(lba, 1, 5));

    room::data_disk_slot_wakes(disk_a, disk_b);

    // One request waits in `one`'s queue when it dies.
    let mut buf = [0u8; SECTOR];
    // SAFETY: `buf` is one sector and outlives the ticket, which is collected below.
    let t = unsafe { submit_raw(disk_a, 7, false, lba, 1, buf.as_mut_ptr(), 0) }.unwrap();
    one.dead.store(true, Ordering::SeqCst);
    assert_eq!(read_raw(disk_a, lba, 1, &mut [0; SECTOR]), Err(BlockError::NoDevice));
    assert_eq!(at(&a, 3), Err(Miss::Gone), "its name outlived it");
    assert_eq!(read_raw(disk_b, 40, 1, &mut [0; SECTOR]), Ok(()), "the other disk went with it");
    assert!(at(&b, 0).is_ok());
    for _ in 0..DATA_DISKS - 2 {
        let more = disk_with(&std::array::from_fn(|i| (one.starts.load(Ordering::SeqCst) + i) as u8));
        let _ = data_disks::add(Bound::Host(more));
    }
    assert!(!data_disks::room(), "a place with a request out was given away");
    assert_eq!(wait_raw(t), Err(BlockError::NoDevice), "the request ends");
    assert!(data_disks::room());
    // The same disk, back.
    one.dead.store(false, Ordering::SeqCst);
    data_disks::add(Bound::Host(one)).unwrap();
    let (disk_a, lba) = at(&a, 3).unwrap();
    read_raw(disk_a, lba, 1, &mut buf).unwrap();
    assert_eq!(buf[..], pattern(lba, 1, 5)[..]);

    // A volume on it holds the disk, not its place: another disk there is not written.
    let mut vol = Medium::of(disk_a).unwrap();
    assert_eq!((vol.geometry().sectors, vol.medium_start()), (256, None), "its sectors are not the boot disk's");
    vol.write(50, &pattern(50, 1, 9)).unwrap();
    vol.flush().unwrap();
    assert_eq!(one.medium(50, 1), pattern(50, 1, 9));
    data_disks::device_gone(Bound::Host(one));
    let c = [0xC3u8; 16];
    let three = disk_with(&c);
    // A USB disk is one too.
    data_disks::add(Bound::Usb(three)).unwrap();
    let disk_c = at(&c, 0).unwrap().0;
    let place = |d: Disk| if let Disk::Data(l) = d { l } else { panic!("the boot disk") };
    assert_eq!(place(disk_c).n, place(disk_a).n, "the premise: the same place");
    assert_eq!(vol.write(50, &pattern(50, 1, 9)), Err(BlockError::NoDevice), "a volume wrote to another disk");
    // Nor by a request that found its disk before the other one came.
    assert_eq!(write_raw(disk_a, 50, 1, &pattern(50, 1, 9)), Err(BlockError::NoDevice), "a request went to the next disk in the place");
    assert_eq!(read_raw(disk_a, 50, 1, &mut buf), Err(BlockError::NoDevice));
    // SAFETY: nothing is queued.
    assert!(unsafe { submit_raw(disk_a, 7, true, 50, 1, buf.as_mut_ptr(), 0) }.is_err());
    assert!(raw_max_sectors(disk_a).is_none() && Medium::of(disk_a).is_none());
    assert_eq!(three.medium(50, 1), vec![0; SECTOR]);
    assert_eq!(vol.geometry().sectors, 0);
    let next = Medium::of(disk_c).unwrap();
    let (was, is) = (vol.disk_start().unwrap(), next.disk_start().unwrap());
    assert_eq!((was.1, is.1), (0, 0));
    assert!(was.0 != is.0 && was.0 != BOOT_DISK && is.0 != BOOT_DISK, "two disks have one number");
    assert_eq!(Medium::of(Disk::Boot).unwrap().disk_start(), Medium::of(Disk::Boot).unwrap().medium_start().map(|s| (BOOT_DISK, s)));
    assert!(Medium::of(Disk::Boot).unwrap().medium_start().is_some(), "a swap file on the boot disk has no sectors");
    assert!(Medium::of(disk_c).unwrap().read(50, &mut buf).is_ok(), "the new disk ended with the old one's volume");
    data_disks::device_gone(Bound::Usb(one));
    assert!(at(&c, 0).is_ok(), "another disk of its kind went");
    // Whoever is at a disk when it goes keeps its place from the next one.
    let late = data_disks::of(place(disk_c)).unwrap();
    data_disks::device_gone(Bound::Usb(three));
    assert!(at(&c, 0).is_err());
    assert!(!data_disks::room(), "the place of a disk somebody is at was given away");
    assert_eq!(late.q.write(late.hw, 7, 50, 1, 0, &pattern(50, 1, 9)).map_err(BlockError::from), Err(BlockError::NoDevice));
    assert_eq!(three.medium(50, 1), vec![0; SECTOR], "written after it was gone");
    // The next stick waits for the place, not for ever, and only when somebody is about to leave one.
    let d = [0xD4u8; 16];
    let next_stick = Bound::Usb(disk_with(&d));
    let mut naps = 0;
    assert_eq!(data_disks::add_waiting(next_stick, 3, || naps += 1), Err(AddError::Held));
    assert_eq!(naps, 3);
    let mut late = Some(late);
    data_disks::add_waiting(next_stick, 3, || drop(late.take())).expect("its place came free after the first look");
    assert!(at(&d, 0).is_ok());
    let one_more = Bound::Host(disk_with(&[0xE5; 16]));
    assert_eq!(data_disks::add_waiting(one_more, 3, || panic!("nobody is leaving")), Err(AddError::Full));
    data_disks::device_gone(next_stick);
    assert!(data_disks::room());
    a_blank_disk_is_written_on_a_persons_word_alone();
    #[cfg(feature = "repair-target")]
    a_repair_writes_one_partition();
}

/// Part of the test above, for its hooks. The kernel's repair of a used disk: only after the yes to that question, in its time, on the disk
/// that was shown, inside one partition, and until it says it is over.
/// Canary `repair-any-sector-canary`. Mutants `repair-old-yes`, `repair-any-stick`, `repair-over-ignored`, `repair-mounted-disk`, `repair-disk-left-open`,
/// `repair-look-writes`.
#[cfg(feature = "repair-target")]
fn a_repair_writes_one_partition() {
    use crate::blkdev::Medium;
    use crate::data_disks;
    use crate::install::{self, answer, answered, ask_repair, look_at, repair_due, repair_over, waiting, writing, Answer, Unfit};
    use crate::queue::Bound;
    use azos_drv_api::block::{DiskId, DiskPath};
    install::reset_for_tests();
    const ME: u32 = 11;
    const END: u64 = 1000;
    let name = DiskName { path: DiskPath::Pci { function: 0x30, port: None }, id: DiskId::serial(b"REPAIR ME           ").unwrap() };
    let other = DiskName { path: DiskPath::Pci { function: 0x31, port: None }, ..name };
    let found = || -> &'static Fake {
        let d: &'static Fake = Box::leak(Box::new(Fake { name: Some(name), ..Fake::new(256, 8, 3) }));
        let gpt = gpt_of(&[0xC7; 16]);
        {
            let mut g = d.inner.lock().unwrap();
            g.cache[..gpt.len()].copy_from_slice(&gpt);
            let head = &mut g.cache[40 * SECTOR..41 * SECTOR];
            head[82..87].copy_from_slice(b"FAT32");
            head[510..].copy_from_slice(&[0x55, 0xAA]);
        }
        data_disks::add(Bound::Host(d)).unwrap();
        d
    };
    let gone = |d: &'static Fake| data_disks::device_gone(Bound::Host(d));
    let d = found();
    let ask_for = |name: &DiskName| ask_repair(name, ME, |_| false, &|| false);
    let asked = || ask_for(&name).unwrap().question;
    let due = |now| repair_due(ME, now);

    assert_eq!(ask_for(&other), Err(Unfit::Gone));
    assert_eq!(ask_repair(&name, ME, |guid| *guid == [0xC7; 16], &|| false), Err(Unfit::NoSystem), "a signed row uses the partition");
    d.inner.lock().unwrap().cache[40 * SECTOR + 82] = 0;
    assert_eq!(ask_for(&name), Err(Unfit::NoSystem), "no FAT32 volume");
    d.inner.lock().unwrap().cache[40 * SECTOR + 82] = b'F';
    // What the TPM knows of it is read before anybody is asked, and nothing is written.
    let seen = look_at(&name, |_| false, &|| false).unwrap();
    assert_eq!(look_at(&other, |_| false, &|| false).err(), Some(Unfit::Gone));
    assert_eq!(look_at(&name, |guid| *guid == [0xC7; 16], &|| false).err(), Some(Unfit::NoSystem));
    seen.read(40, &mut [0; SECTOR]).unwrap();
    assert_eq!((seen.write(40, &[7; SECTOR], 0), answered()), (Err(BlockError::Refused), Answer::None));
    let first = asked();
    assert!(waiting(first) && !waiting(first + 1));
    assert_eq!((ask_for(&name), answered(), writing()), (Err(Unfit::Busy), Answer::Waiting, None));
    assert!(due(0).is_none(), "before the answer");
    assert!(!answer(first, false, END) && due(0).is_none());

    assert!(answer(asked(), true, END));
    assert!(repair_due(ME + 1, 0).is_none(), "another task's yes");
    assert_eq!(due(END).map(|t| t.err()), Some(Some(name)), "an old yes");
    assert!(answer(asked(), true, END));
    d.arrivals.fetch_add(1, Ordering::SeqCst);
    assert_eq!(due(0).map(|t| t.err()), Some(Some(name)), "it was pulled after it was shown");

    assert!(answer(asked(), true, END));
    let disk = due(END - 1).unwrap().unwrap();
    assert_eq!((answered(), writing().is_some(), disk.sectors(), disk.block_shift()), (Answer::Waiting, true, 256, 9));
    let one = [7u8; SECTOR];
    disk.read(1, &mut [0; SECTOR]).unwrap();
    for at in [0, 39, 100, 255, u64::MAX] {
        assert_eq!(disk.write(at, &one, 0), Err(BlockError::Refused), "outside the partition, at {at}");
    }
    assert_eq!(disk.write(99, &[7; 2 * SECTOR], 0), Err(BlockError::Refused), "over its end");
    for at in [40, 99] {
        disk.write(at, &one, 0).unwrap();
        assert_eq!(d.medium(at, 1), one);
    }
    disk.flush().unwrap();
    assert_eq!(d.durable(99, 1), one);
    // Another stick in the same device, while it is written.
    *d.now.lock().unwrap() = Some((Some(other), 256));
    assert_eq!((disk.write(40, &one, 0), disk.read(40, &mut [0; SECTOR])), (Err(BlockError::NoDevice), Err(BlockError::NoDevice)));
    *d.now.lock().unwrap() = None;
    repair_over(ME + 1);
    disk.write(40, &one, 0).unwrap();
    repair_over(ME);
    assert_eq!((disk.write(40, &one, 0), answered(), writing()), (Err(BlockError::NoDevice), Answer::None, None), "written after the repair");
    assert_eq!(ask_for(&name), Err(Unfit::Held), "once in a start");
    gone(d);

    // The kernel put a volume on it between the yes and the repair.
    let d = found();
    assert!(answer(asked(), true, END));
    let at = crate::registry::find(&[0xC7; 16]).unwrap().0;
    let _volume = Medium::of(at).unwrap();
    assert_eq!(due(0).map(|t| t.err()), Some(Some(name)));
    gone(d);

    // A start of the recovery medium: no row reaches the machine's disk, and a person can still be asked about it.
    let d = found();
    crate::registry::keep_data_disks_shut();
    assert!(crate::registry::find(&[0xC7; 16]).is_none() && !crate::registry::grantable(&[0xC7; 16]));
    assert!(!answer(asked(), false, END));
    gone(d);
    crate::registry::reset_for_tests();
    install::reset_for_tests();
    a_disk_nobody_is_asked_about_is_told();
}

/// Part of the test above. Each disk that a person cannot be asked about is told once, or is turned down when it is looked at, with its
/// reason; and none is read past its time.
/// Mutants `repair-unasked-serial`, `repair-unasked-dropped`, `repair-unasked-overwritten`, `repair-unasked-no-names`, `repair-look-no-limit`,
/// `repair-late-is-unread`, `repair-unread-is-empty`, `repair-damaged-is-unread`.
#[cfg(feature = "repair-target")]
fn a_disk_nobody_is_asked_about_is_told() {
    use crate::data_disks::{self, untold};
    use crate::install::{ask_repair, look_at, Unasked, Unfit};
    use crate::queue::Bound;
    use azos_drv_api::block::{DiskId, DiskPath};
    let name = DiskName { path: DiskPath::Pci { function: 0x38, port: None }, id: DiskId::serial(b"ODD ONE             ").unwrap() };
    let with = |name: Option<DiskName>, change: &dyn Fn(&mut [u8])| -> &'static Fake {
        let d: &'static Fake = Box::leak(Box::new(Fake { name, ..Fake::new(256, 8, 3) }));
        let gpt = gpt_of(&[0xC8; 16]);
        let mut g = d.inner.lock().unwrap();
        g.cache[..gpt.len()].copy_from_slice(&gpt);
        change(&mut g.cache);
        drop(g);
        d
    };
    let mbr = |disk: &mut [u8]| {
        disk[SECTOR..3 * SECTOR].fill(0);
        disk[446 + 4] = 0x0C;
        disk[454..458].copy_from_slice(&40u32.to_le_bytes());
        disk[458..462].copy_from_slice(&60u32.to_le_bytes());
    };
    let damaged = |disk: &mut [u8]| disk[SECTOR + 40] ^= 1;
    let told = |name, why| Some(Unasked { name, sectors: 256, why });
    while untold().is_some() {}

    // No serial number: a person could not say which one they mean. Two of them, and the second does not take the first one's place.
    for _ in 0..2 {
        let d = with(None, &|_| {});
        data_disks::add(Bound::Host(d)).unwrap();
        data_disks::device_gone(Bound::Host(d));
    }
    assert_eq!([untold(), untold(), untold()], [told(None, Unfit::NoSerial), told(None, Unfit::NoSerial), None]);

    // One that cannot be used at all is told as it comes, or, where an installer may have it, when it is looked at.
    let unread = with(Some(name), &|_| {});
    *unread.bad.lock().unwrap() = (0, u32::MAX);
    for (d, why) in [(with(Some(name), &mbr), Unfit::NoNames), (with(Some(name), &damaged), Unfit::Damaged), (unread, Unfit::Unread)] {
        let _ = data_disks::add(Bound::Host(d));
        let found = untold().map(|u| (u.name, u.why)).or_else(|| Some((Some(name), look_at(&name, |_| false, &|| false).err()?)));
        assert_eq!(found, Some((Some(name), why)));
        assert_eq!(untold(), None, "told twice");
        data_disks::device_gone(Bound::Host(d));
    }

    // It came whole, and fails or is slow when it is looked at.
    let d = with(Some(name), &|_| {});
    data_disks::add(Bound::Host(d)).unwrap();
    assert_eq!(untold(), None);
    let look = |late: &dyn Fn() -> bool| look_at(&name, |_| false, late).err();
    assert_eq!(look(&|| false), Some(Unfit::NoSystem));
    *d.bad.lock().unwrap() = (40, u32::MAX);
    assert_eq!(look(&|| false), Some(Unfit::Unread), "its system may be there");
    *d.bad.lock().unwrap() = (0, 0);
    let reads = || d.starts.load(Ordering::SeqCst);
    let before = reads();
    look(&|| false);
    let whole = reads() - before;
    // Its time is over after so many reads: it is not read once more, whichever read that is.
    for most in 0..whole {
        let before = reads();
        let late = || reads() - before >= most;
        assert_eq!(look(&late), Some(Unfit::Slow), "{most} of {whole}");
        assert_eq!(reads() - before, most, "read after its time");
    }
    assert_eq!(ask_repair(&name, 11, |_| false, &|| true).err(), Some(Unfit::Slow));
    data_disks::device_gone(Bound::Host(d));
    crate::registry::reset_for_tests();

    for why in [Unfit::Busy, Unfit::Gone, Unfit::Held, Unfit::NoSerial, Unfit::NoNames, Unfit::Damaged, Unfit::Unread, Unfit::Slow, Unfit::NoSystem] {
        assert!(why.words().len() <= 40, "{why:?} is cut on the screen");
    }
}

/// Part of the test above, for its hooks. An installer's disk: one with nothing on it that says which it is, only after the person's yes to
/// that question, only that one, and closed again when its table names partitions or the task that asked ends. A used one is erased first.
/// Canaries: `install-open-unasked-canary` (it is open before the answer), `install-any-disk-canary` (a disk with data is offered as blank),
/// `install-open-outlives-holder-canary`, `install-twin-named-canary` (a GUID the disk beside it has is taken).
/// Mutation: `answer` without looking at the number (an old yes opens the new one).
/// Canary `install-erase-mounted-canary` (a volume comes to be on a disk under the zeros).
/// Mutants `install-open-not-looked-at`, `install-open-any-stick`, `install-write-any-stick`, `install-next-disk-used`, `install-yes-never-ends`, `install-open-yes-never-ends`, `install-pulled-disk-open`, `install-erase-any-stick`, `install-erase-any-size`, `install-erase-looks-once`.
/// `take_to_erase` without `held` (a volume's disk is wiped under it); `answer` that erases itself (the disk's own server waits for it); `erase` without `withdraw` (the old partition still has a name).
fn a_blank_disk_is_written_on_a_persons_word_alone() {
    use crate::blkdev::{write_raw, Medium};
    use crate::data_disks::{self, AddError};
    use crate::install::{self, answer, answered, ask, erase_due, holder_gone, named, number, offered, open_due, Answer, Erase, Why};
    use crate::queue::Bound;
    use crate::registry::{find, resolve, sectors, Miss};
    use azos_devif::block::{badge_of_guid, INSTALL_TARGET};
    use azos_drv_api::block::{DiskId, DiskPath};
    use azos_drv_api::partition::crc32_update;
    if !install::ON {
        return;
    }
    install::reset_for_tests();
    const N: u64 = 4096;
    const ME: u32 = 7;
    /// When each question ends.
    const END: u64 = 1000;
    let name = |serial: &[u8; 20]| DiskName { path: DiskPath::Pci { function: 0x20, port: None }, id: DiskId::serial(serial).unwrap() };
    let disk = |name: Option<DiskName>| -> &'static Fake { Box::leak(Box::new(Fake { name, ..Fake::new(N, 8, 3) })) };
    let table = |guid: &[u8; 16]| {
        let mut gpt = gpt_of(guid);
        let h = &mut gpt[SECTOR..2 * SECTOR];
        for (o, v) in [(32, N - 1), (48, N - 34)] {
            h[o..o + 8].copy_from_slice(&v.to_le_bytes());
        }
        h[16..20].fill(0);
        let crc = crc32_update(0, &h[..92]);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        gpt
    };
    // The one disk listed, asked for.
    let asked = |erase: bool| ask(number(&offered(0, erase).unwrap().name).unwrap(), erase, ME).unwrap().question;

    assert_eq!(data_disks::add(Bound::Host(disk(None))), Err(AddError::Nameless), "it does not say which it is");
    let new = disk(Some(name(b"  S5XX1234          ")));
    data_disks::add(Bound::Host(new)).unwrap();
    let seen = offered(0, false).unwrap();
    assert_eq!((seen.name.id.to_string(), seen.sectors), ("serial S5XX1234".into(), N));
    assert_eq!((offered(1, false), offered(0, true)), (None, None));
    let digest = number(&seen.name).unwrap();
    assert_eq!((ask(1, false, ME), ask(digest, true, ME)), (Err(Why::NoDisk), Err(Why::NoDisk)));
    assert_eq!(resolve(INSTALL_TARGET, 0, 1), Err(Miss::Closed));
    let first = asked(false);
    assert_eq!((answered(), ask(digest, false, ME)), (Answer::Waiting, Err(Why::Busy)));
    assert_eq!(resolve(INSTALL_TARGET, 0, 1), Err(Miss::Closed), "written before the answer");
    answer(first, false, END);
    answer(first, true, END);
    assert_eq!((answered(), sectors(INSTALL_TARGET)), (Answer::Refused, Err(Miss::Closed)), "a late yes");

    // Another disk comes to the place of the one on the screen.
    let second = asked(false);
    answer(first, true, END);
    assert_eq!(answered(), Answer::Waiting, "the yes to an earlier question");
    data_disks::device_gone(Bound::Host(new));
    let other = disk(Some(name(b"OTHER               ")));
    data_disks::add(Bound::Host(other)).unwrap();
    assert!(!answer(second, true, END), "there is nothing left to do for the one that asked");
    assert_eq!((answered(), resolve(INSTALL_TARGET, 0, 1)), (Answer::NotDone, Err(Miss::Closed)));

    // The yes opens nothing by itself: the one that asked looks at the disk again, and no other task.
    let opened = || open_due(ME, END - 1).map(|(_, open)| open);
    assert_eq!(opened(), None);
    let before = other.starts.load(Ordering::SeqCst);
    assert!(answer(asked(false), true, END));
    assert_eq!((open_due(ME + 1, 0), answered(), sectors(INSTALL_TARGET)), (None, Answer::Waiting, Err(Miss::Closed)));
    let heard = other.starts.load(Ordering::SeqCst);
    assert_eq!((opened(), answered(), sectors(INSTALL_TARGET)), (Some(true), Answer::Open, Ok(N)));
    assert!(before < heard && heard < other.starts.load(Ordering::SeqCst), "it was not read again after the answer");
    // Another stick in the same device once it is open: no request reaches it.
    *other.now.lock().unwrap() = Some((Some(name(b"SWAPPED             ")), N));
    assert_eq!((answered(), resolve(INSTALL_TARGET, 0, 1), named()), (Answer::NotDone, Err(Miss::Gone), Err(Why::Closed)));
    *other.now.lock().unwrap() = None;
    assert!(holder_gone(ME));
    // Between the question and the write: another by its name, another by its size, and this one with something on it.
    for (name, sectors) in [(Some(name(b"SWAPPED             ")), N), (other.name(), N - 8)] {
        answer(asked(false), true, END);
        *other.now.lock().unwrap() = Some((name, sectors));
        assert_eq!(opened(), Some(false), "a disk nobody was asked about is open");
        *other.now.lock().unwrap() = None;
        assert_eq!((answered(), resolve(INSTALL_TARGET, 0, 1)), (Answer::NotDone, Err(Miss::Closed)));
        assert!(offered(0, false).is_some(), "the disk that was asked about is a used one");
    }
    // The same disk, pulled and put back: once it is open, and before the yes is acted on.
    let pulled = || other.arrivals.fetch_add(1, Ordering::SeqCst);
    answer(asked(false), true, END);
    assert_eq!((opened(), answered()), (Some(true), Answer::Open));
    pulled();
    assert_eq!((answered(), resolve(INSTALL_TARGET, 0, 1), named()), (Answer::NotDone, Err(Miss::Gone), Err(Why::Closed)));
    answer(asked(false), true, END);
    pulled();
    assert_eq!((opened(), resolve(INSTALL_TARGET, 0, 1)), (Some(false), Err(Miss::Closed)), "nobody saw it all the time");
    // A write that a reset cut is sent again to the disk that was opened, and to no other. One that was resolved before that disk left is not sent at all.
    let there: &'static Fake = other;
    let starts = || there.starts.load(Ordering::SeqCst);
    let comes = || Some(Box::new(move || { there.arrivals.fetch_add(1, Ordering::SeqCst); }) as Box<dyn FnOnce() + Send>);
    answer(asked(false), true, END);
    assert_eq!(opened(), Some(true));
    let (at, lba) = resolve(INSTALL_TARGET, 0, 1).unwrap();
    let before = starts();
    there.abandon.store(true, Ordering::SeqCst);
    assert_eq!((write_raw(at, lba, 1, &[0; SECTOR]), starts()), (Ok(()), before + 2), "the disk was there all the time");
    there.abandon.store(true, Ordering::SeqCst);
    *there.on_start.lock().unwrap() = comes();
    assert_eq!((write_raw(at, lba, 1, &[0; SECTOR]), starts()), (Err(BlockError::Io), before + 3), "sent again to the disk that came");
    assert_eq!((write_raw(at, lba, 1, &[0; SECTOR]), starts()), (Err(BlockError::Io), before + 3), "sent to it at all");
    assert_eq!(answered(), Answer::NotDone);
    // The time of the question is over.
    answer(asked(false), true, END);
    assert_eq!((open_due(ME, END).map(|(_, open)| open), answered()), (Some(false), Answer::NotDone), "an old yes");
    assert!(offered(0, false).is_some(), "the disk of an old yes is a used one");

    answer(asked(false), true, END);
    other.inner.lock().unwrap().cache[(N as usize - 1) * SECTOR] = 1;
    assert_eq!((opened(), answered()), (Some(false), Answer::NotDone), "written over though it is not blank");
    assert_eq!((offered(0, false), offered(0, true).is_some()), (None, true));
    // Emptied, and found so when it is put in again.
    other.inner.lock().unwrap().cache.fill(0);
    data_disks::device_gone(Bound::Host(other));
    data_disks::add(Bound::Host(other)).unwrap();
    // Another disk has the place by the time the yes is acted on: it is not the one that is called used.
    answer(asked(false), true, END);
    data_disks::device_gone(Bound::Host(other));
    let third = disk(Some(name(b"THIRD               ")));
    data_disks::add(Bound::Host(third)).unwrap();
    assert_eq!((opened(), offered(0, false).map(|b| b.name)), (Some(false), third.name));
    data_disks::device_gone(Bound::Host(third));
    data_disks::add(Bound::Host(other)).unwrap();

    // It ends with the task that asked, asked or open.
    asked(false);
    assert!(!holder_gone(ME + 1) && holder_gone(ME));
    assert_eq!(answered(), Answer::None);
    answer(asked(false), true, END);
    assert_eq!((holder_gone(ME), opened()), (true, None), "a yes nobody is left to act on");
    answer(asked(false), true, END);
    assert_eq!((opened(), answered()), (Some(true), Answer::Open));
    assert!(holder_gone(ME));
    assert_eq!(sectors(INSTALL_TARGET), Err(Miss::Closed), "open to whoever has the right next");

    // Written, with a GUID the disk beside it has, then with one of its own.
    answer(asked(false), true, END);
    assert_eq!((opened(), sectors(INSTALL_TARGET), named()), (Some(true), Ok(N), Err(Why::Table)));
    *other.flush_status.lock().unwrap() = HwStatus::Io;
    assert_eq!((named(), answered()), (Err(Why::Lost), Answer::Open), "an installer took a failed flush for a durable image");
    *other.flush_status.lock().unwrap() = HwStatus::Ok;
    assert_eq!(resolve(INSTALL_TARGET, N - 1, 2), Err(Miss::Range));
    let (at, lba) = resolve(INSTALL_TARGET, 0, 3).unwrap();
    let taken = [0xB2u8; 16];
    assert!(find(&taken).is_some_and(|f| f.0 != at), "the premise: a named partition of another disk");
    write_raw(at, lba, 3, &table(&taken)).unwrap();
    assert_eq!((named(), answered()), (Err(Why::Twin), Answer::Open));
    let guid = [0xE5u8; 16];
    write_raw(at, lba, 3, &table(&guid)).unwrap();
    assert_eq!(named(), Ok(1));
    assert_eq!((answered(), sectors(INSTALL_TARGET), offered(0, false)), (Answer::None, Err(Miss::Closed), None), "it stayed open");
    assert_eq!(resolve(badge_of_guid(&guid), 0, 1), Ok((at, 40)));

    // It is a used disk now: refused, until all of it may be erased, which is another question.
    let used = number(&offered(0, true).unwrap().name).unwrap();
    assert_eq!(ask(used, false, ME), Err(Why::Used));
    // The answer is heard by the task that reads the keyboards, which may be the one that serves this disk: it writes nothing. The one that asked does.
    let question = asked(true);
    let before = other.starts.load(Ordering::SeqCst);
    answer(question, true, END);
    assert_eq!((other.starts.load(Ordering::SeqCst), answered()), (before, Answer::Waiting), "the disk was written where the answer was heard");
    assert_eq!((erase_due(ME + 1, 0), holder_gone(ME)), (None, true), "a yes nobody is left to act on");
    assert_eq!((erase_due(ME, END - 1), answered()), (None, Answer::None));
    answer(asked(true), true, END);
    // No volume comes to be on it between the look at who uses it and the last zero.
    let mounted: &'static Mutex<Option<bool>> = Box::leak(Box::new(Mutex::new(None)));
    *other.on_start.lock().unwrap() = Some(Box::new(move || *mounted.lock().unwrap() = Some(Medium::of(at).is_some())));
    let done = erase_due(ME, END - 1).map(|(name, how)| (number(&name).unwrap(), how));
    assert_eq!((*mounted.lock().unwrap(), done), (Some(false), Some((used, Erase::Edges))), "a volume on a disk under the zeros");
    assert_eq!((answered(), sectors(INSTALL_TARGET)), (Answer::Erased(Erase::Edges), Err(Miss::Closed)), "one yes was enough to write");
    assert_eq!((find(&guid), other.medium(0, 3)), (None, vec![0; 3 * SECTOR]));
    assert_eq!((offered(0, true), offered(0, false).and_then(|b| number(&b.name))), (None, Some(used)));

    // The yes ends with its question, however late the one that asked comes for it.
    write_raw(at, lba, 3, &table(&guid)).unwrap();
    assert_eq!(ask(used, false, ME), Err(Why::Used), "blank when it was found, not when it was asked for");
    let writes = || other.medium(0, 3);
    let kept = writes();
    let came_to = |now: u64| erase_due(ME, now).map(|(_, how)| how);
    answer(asked(true), true, END);
    assert_eq!(came_to(END), Some(Erase::Failed), "an old yes");
    assert_eq!((answered(), writes() == kept), (Answer::NotDone, true));

    // Another stick in the same device: the place and the object are the ones that were asked about. By its name, then by its size.
    for (name, sectors) in [(Some(name(b"SWAPPED             ")), N), (other.name(), N - 8)] {
        answer(asked(true), true, END);
        *other.now.lock().unwrap() = Some((name, sectors));
        assert_eq!(came_to(END - 1), Some(Erase::Failed));
        *other.now.lock().unwrap() = None;
        assert_eq!((answered(), writes() == kept), (Answer::NotDone, true), "zeros over a disk nobody was asked about");
    }
    answer(asked(true), true, END);
    pulled();
    assert_eq!((came_to(END - 1), writes() == kept), (Some(Erase::Failed), true), "it was pulled after it was shown");
    // Pulled and put back before the question, and again after it: the second time is not taken for the first.
    other.unmet.store(true, Ordering::SeqCst);
    answer(asked(true), true, END);
    other.unmet.store(true, Ordering::SeqCst);
    assert_eq!((came_to(END - 1), writes() == kept), (Some(Erase::Failed), true), "a disk that came after the question");
    // It leaves between two writes: the rest is not written.
    answer(asked(true), true, END);
    let swapped: &'static Fake = other;
    *other.on_start.lock().unwrap() = Some(Box::new(move || *swapped.now.lock().unwrap() = Some((None, N))));
    let before = other.starts.load(Ordering::SeqCst);
    assert_eq!(came_to(END - 1), Some(Erase::Failed));
    *other.now.lock().unwrap() = None;
    // One run of 64 sectors, eight to a command.
    assert_eq!(other.starts.load(Ordering::SeqCst), before + 8);

    // Another comes under the first zeros, with the same name, and a reset ends them: neither they nor the rest go to it.
    write_raw(at, lba, 3, &table(&guid)).unwrap();
    answer(asked(true), true, END);
    there.abandon.store(true, Ordering::SeqCst);
    *there.on_start.lock().unwrap() = comes();
    let before = starts();
    assert_eq!((came_to(END - 1), starts()), (Some(Erase::Failed), before + 1));

    // One the kernel has a volume on is not erased.
    write_raw(at, lba, 3, &table(&guid)).unwrap();
    let _volume = Medium::of(at).unwrap();
    assert_eq!(ask(used, true, ME), Err(Why::Busy));
    data_disks::device_gone(Bound::Host(other));
    a_disk_that_erases_itself_is_not_believed();
}

/// Part of the test above, for its hooks. The disk's own erase counts only when what it held is gone; zeros go over the tables whatever it says.
/// It goes on without whoever asked, and over a power cut, and the disk is no blank one until it has ended.
/// Mutants `erase-own-believed`, `erase-own-begun-twice`, `erase-own-unfinished-ignored`, `erase-own-left-erasing`, `erase-own-no-zeros`, `install-yes-ends-midway`.
fn a_disk_that_erases_itself_is_not_believed() {
    use crate::data_disks;
    use crate::install::{answer, answered, ask, erase_due, holder_gone, number, offered, Answer, Erase, Why};
    use crate::queue::Bound;
    use azos_drv_api::block::{DiskId, DiskPath};
    const N: u64 = 4096;
    const ME: u32 = 9;
    const FAR: u64 = 2048;
    let name = DiskName { path: DiskPath::Pci { function: 0x28, port: None }, id: DiskId::serial(b"ERASES ITSELF       ").unwrap() };
    // A disk with something in every sector, found in the state `step`.
    let found = |step: EraseStep| -> &'static Fake {
        let d: &'static Fake = Box::leak(Box::new(Fake { name: Some(name), own: true, step: Mutex::new(Some(step)), ..Fake::new(N, 8, 3) }));
        for (s, b) in d.inner.lock().unwrap().cache.chunks_mut(SECTOR).enumerate() {
            b[..8].copy_from_slice(&(s as u64 + 1).to_le_bytes());
        }
        data_disks::add(Bound::Host(d)).unwrap();
        d
    };
    let says = |d: &Fake, step| *d.step.lock().unwrap() = Some(step);
    let cleared = |d: &Fake| d.inner.lock().unwrap().cache.fill(0xFF);
    // The time of the question is over from the second turn on: an erase that has begun goes on.
    let now = Cell::new(0);
    let yes = || {
        now.set(0);
        answer(ask(number(&offered(0, true).unwrap().name).unwrap(), true, ME).unwrap().question, true, 1)
    };
    let turn = || erase_due(ME, now.replace(1)).map(|(_, how)| how);
    let far = |d: &Fake| d.medium(FAR, 1)[..8] == (FAR + 1).to_le_bytes();
    let zeros = |d: &Fake| d.medium(0, 8) == vec![0; 8 * SECTOR] && d.medium(N - 8, 8) == vec![0; 8 * SECTOR];
    let gone = |d: &'static Fake| data_disks::device_gone(Bound::Host(d));

    let d = found(EraseStep::Idle);
    yes();
    assert_eq!((turn(), answered(), d.begun.load(Ordering::SeqCst)), (None, Answer::Erasing(0), 1));
    assert_eq!(ask(number(&name).unwrap(), true, ME), Err(Why::Busy));
    says(d, EraseStep::Running(0x4000));
    assert_eq!((erase_due(ME + 1, 0), answered()), (None, Answer::Erasing(0)), "another task's turn");
    assert_eq!((turn(), answered()), (None, Answer::Erasing(0x4000)));
    // It says nothing for a while.
    *d.step.lock().unwrap() = None;
    assert_eq!((turn(), answered()), (None, Answer::Erasing(0x4000)));
    cleared(d);
    says(d, EraseStep::Done);
    assert_eq!((turn(), answered(), zeros(d)), (Some(Erase::Whole), Answer::Erased(Erase::Whole), true));
    assert_eq!((offered(0, true), offered(0, false).map(|b| b.name)), (None, Some(name)));
    gone(d);

    // It says that it did, and what it held is still there.
    let d = found(EraseStep::Idle);
    yes();
    assert_eq!(turn(), None);
    says(d, EraseStep::Done);
    assert_eq!((turn(), far(d), zeros(d)), (Some(Erase::EdgesOnly), true, true), "a disk that lies was believed");
    gone(d);

    // It refuses, at once or in the middle.
    let d = found(EraseStep::Idle);
    d.refuses_erase.store(true, Ordering::SeqCst);
    yes();
    assert_eq!((turn(), zeros(d), d.given_up.load(Ordering::SeqCst)), (Some(Erase::EdgesOnly), true, 1));
    gone(d);
    let d = found(EraseStep::Idle);
    yes();
    assert_eq!(turn(), None);
    says(d, EraseStep::Failed);
    assert_eq!((turn(), zeros(d), d.given_up.load(Ordering::SeqCst)), (Some(Erase::EdgesOnly), true, 1));
    gone(d);

    // Whoever asked ends. The disk goes on, and the next one who asks waits for the same erase.
    let d = found(EraseStep::Idle);
    yes();
    assert_eq!(turn(), None);
    assert!(holder_gone(ME));
    assert_eq!((answered(), offered(0, false), offered(0, true).map(|b| b.name)), (Answer::None, None, Some(name)));
    yes();
    assert_eq!((turn(), d.begun.load(Ordering::SeqCst)), (None, 1), "begun again over itself");
    cleared(d);
    says(d, EraseStep::Done);
    assert_eq!((turn(), zeros(d)), (Some(Erase::EdgesOnly), true), "what it held was not known any more");
    gone(d);

    // The power went. It is found still at it, reading nothing.
    let d = found(EraseStep::Running(9));
    assert_eq!((offered(0, false), offered(0, true).map(|b| b.name)), (None, Some(name)), "a disk that erases itself was lost, or taken for a blank one");
    yes();
    assert_eq!((turn(), answered(), d.begun.load(Ordering::SeqCst)), (None, Answer::Erasing(9), 0));
    gone(d);
    assert_eq!((turn(), answered()), (Some(Erase::Failed), Answer::NotDone), "taken out in the middle");
}

/// Mutant `erase-own-waits-for-ever`.
#[test]
fn standing_erase_given_up() {
    use crate::own_erase::Patience;
    let quiet = azos_limits::BLK_ERASE_QUIET_MIN as u64 * 60_000;
    let mut p = Patience::new(0, 0);
    assert!(p.hears(Some(0), quiet - 1));
    assert!(p.hears(Some(1), quiet), "a step forward");
    assert!(p.hears(None, 2 * quiet - 1));
    assert!(!p.hears(Some(1), 2 * quiet), "it stood still");
}

/// Part of the test above, which owns the bound disk.
/// Mutants `boot-part-why-one-copy`, `boot-part-why-unasked-lost`.
/// Canaries: `boot-part-any-disk-canary` takes a disk without the partition, `boot-part-first-copy-canary` the first of two that have it.
fn the_disk_the_loader_booted_from_is_the_only_one_taken(hw: &'static Fake) {
    use crate::boot_part::{self, ask, ask_queue, virtio_blk_wants, why_absent, worth_asking, Absent, Boot, Found, Named};
    use crate::{blkdev, queue};
    use azos_drv_api::partition::{crc32_update, guid_from_text};
    let mine = guid_from_text(b"01020304-0506-0708-090a-0b0c0d0e0f10").unwrap();
    let gpt = gpt_of(&mine);
    blkdev::write(0, 3, &gpt).unwrap();
    let expect = |boot: Option<Boot>, all_asked| boot_part::expect(boot.map_or(Named::Nothing, Named::Partition), all_asked);

    // One boot: what the loader said, the bound disk asked first and then a second one with the table `second`, and how it ended.
    let boot = |said: Option<Boot>, second: Option<(Option<u32>, &[u8])>| {
        expect(said, false);
        let _ = queue::bind(queue::Bound::Host(hw));
        let first = ask_queue(None, hw);
        if let Some((function, table)) = second {
            let took = ask(function, 256, 9, |lba, buf| {
                buf.copy_from_slice(table.get(lba as usize * SECTOR..).and_then(|t| t.get(..SECTOR)).ok_or(())?);
                Ok(())
            });
            assert!(!(first && took), "two boot disks");
        }
        let up = blkdev::init().is_ok();
        assert_eq!(up, blkdev::capacity_sectors() == 256);
        assert_eq!(up, queue::bound().is_some(), "no boot disk: nothing answers for it");
        (up, boot_part::found().holders)
    };
    let named = Boot { partition: mine, disk: None, function: None, port: None };
    assert_eq!(boot(Some(named), None), (true, 1));
    assert_eq!(why_absent(), None);
    // A disk whose table cannot be read is not the one.
    hw.fail_read_medium.store(true, Ordering::SeqCst);
    assert_eq!(boot(Some(named), None), (false, 0));
    let mut other = mine;
    other[15] ^= 1;
    assert_eq!(boot(Some(Boot { partition: other, ..named }), None), (false, 0), "another disk was taken");
    assert_eq!(why_absent(), Some(Absent::Nowhere));
    assert_eq!(boot(None, None), (true, 0), "a loader that names none: the first disk");

    // A whole copy: nothing in the tables tells it apart.
    assert_eq!(boot(Some(named), Some((None, &gpt[..]))), (false, 2), "one of two copies was taken");
    assert_eq!(why_absent(), Some(Absent::TwoCopies));
    // The same partition in the table of another disk.
    let mut copy = gpt.clone();
    copy[SECTOR + 56..SECTOR + 72].fill(0xD2);
    let h = &mut copy[SECTOR..2 * SECTOR];
    h[16..20].fill(0);
    let crc = crc32_update(0, &h[..92]);
    h[16..20].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(boot(Some(named), Some((None, &copy[..]))), (false, 2));
    let with_disk = |disk| Some(Boot { disk: Some(disk), ..named });
    assert_eq!(boot(with_disk([0; 16]), Some((None, &copy[..]))), (true, 1), "the disk's GUID is the loader's");
    assert_eq!(boot(with_disk([0xD1; 16]), Some((None, &copy[..]))), (false, 0), "the partition is on two other disks");

    // The firmware said which controller: the others are not asked, copy or not.
    expect(Some(named), false);
    boot_part::behind(0x18);
    assert!(worth_asking(Some(0x18), false) && !worth_asking(Some(0x18), true));
    assert!(!worth_asking(Some(0x20), false) && !worth_asking(None, false));
    assert!(!ask(Some(0x20), 256, 9, |_, _| panic!("asked")));
    assert_eq!(boot_part::found(), Found { holders: 0, unasked: 0 });
    // The virtio-blk driver holds one disk: the loader's, if that is its own function.
    assert!(virtio_blk_wants(0x18, false) && !virtio_blk_wants(0x20, false), "another function took the driver");
    assert!(!virtio_blk_wants(0x18, true));
    assert_eq!(boot_part::found(), Found { holders: 0, unasked: 1 }, "a disk nobody could ask is counted");
    // With the boot disk bound, another function's disk is a data disk.
    queue::bind(queue::Bound::Host(hw)).unwrap();
    assert!(virtio_blk_wants(0x20, false) && !virtio_blk_wants(0x20, true));
    queue::unbind();
    // A second controller of a driver that drives one: it may hold a copy. Only a build that verifies its boot stops there.
    for (all_asked, up) in [(false, true), (true, false)] {
        expect(Some(named), all_asked);
        let _ = queue::bind(queue::Bound::Host(hw));
        assert!(ask_queue(None, hw));
        boot_part::note_unasked();
        assert_eq!((blkdev::init().is_ok(), blkdev::capacity_sectors() != 0), (up, up), "all_asked {all_asked}");
        assert_eq!(why_absent(), (!up).then_some(Absent::Unasked), "all_asked {all_asked}");
    }
    assert_eq!(boot_part::found(), Found { holders: 1, unasked: 1 });
    // Without it, a disk bound already does not end the search.
    expect(Some(named), false);
    assert!(worth_asking(None, true));
    expect(None, false);
    assert!(worth_asking(None, false) && !worth_asking(None, true));
    assert!(virtio_blk_wants(0x20, false));
    a_name_that_is_no_guid_is_not_silence(hw);
    let _ = queue::bind(queue::Bound::Host(hw));
}

/// Mutants `boot-part-bad-name-silent`, `boot-part-bad-name-no-disk`, `boot-part-why-no-guid`.
fn a_name_that_is_no_guid_is_not_silence(hw: &'static Fake) {
    use crate::boot_part::{absent, ask_queue, expect, settle, why_absent, Absent, Named};
    use crate::queue;
    for (said, missing) in [(Named::Nothing, false), (Named::Unusable, true)] {
        expect(said, false);
        assert!(!settle(false));
        assert_eq!(absent(), missing, "{said:?} and no disk");
        assert_eq!(why_absent(), missing.then_some(Absent::NoGuid), "{said:?} and no disk");
        expect(said, false);
        let _ = queue::bind(queue::Bound::Host(hw));
        assert!(ask_queue(None, hw) && settle(true), "{said:?}: the first disk is taken");
        assert!(!absent() && queue::bound().is_some(), "{said:?}");
    }
}

/// Mutants `boot-part-bad-name-unsaid`, `boot-part-bad-name-admitted`.
#[test]
fn bad_name_with_no_disk_is_reported() {
    let kernel = include_str!("../../../../../kernel/src/boot/boot_part.rs");
    assert!(kernel.contains("    part::expect(said, "), "the search is not told of a name that is no GUID");
    let report = kernel.split("pub(crate) fn report(").nth(1).and_then(|r| r.split("\n}\n").next()).unwrap();
    assert_eq!(report.matches("return").count(), 1);
    assert!(report.contains("        Named::Nothing if !up => return,\n"), "only a loader that names nothing goes unsaid");
    assert!(report.contains("Reason::NotAllAsked | Reason::LoaderUnusable => !up,"), "recorded as refused");
    assert!(report.contains("Reason::LoaderUnusable if !up => azos_records::kerr!("));
}

/// A firmware that read the loader from an MBR disk names a partition, whatever the command line leaves out; and where the
/// disk is decides what the person is told to do.
/// Mutants `boot-part-mbr-unnamed`, `boot-part-mbr-kernel-silent`, `boot-part-usb-untold`.
#[test]
fn mbr_medium_names_a_partition() {
    use crate::boot_part::{from_cmdline, Named};
    let said = |line: &str| from_cmdline(line.as_bytes()).from_a_partition();
    assert_eq!(said("console=ttyS0"), Named::Unusable);
    let own = "azos.part=c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
    assert_eq!(said(own), from_cmdline(own.as_bytes()), "a GUID on the command line still counts");
    let kernel = include_str!("../../../../../kernel/src/boot/boot_part.rs");
    let body = |name: &str| kernel.split(name).nth(1).and_then(|r| r.split("\n}\n").next()).unwrap();
    let note = body("pub(crate) fn note(");
    assert!(note.contains("*FIRMWARE.lock() = firmware.map(|b| b.usb);"));
    assert!(note.contains("if firmware.is_some() { said.from_a_partition() } else { said }"));
    let why: Vec<&str> = body("pub(crate) fn no_volume(").lines().map(str::trim).filter(|l| l.contains(" => ")).collect();
    assert_eq!(why, [
        "_ if disk => NoVolume::Damaged,",
        "None => NoVolume::NoDisk,",
        "Some(Absent::TwoCopies) => NoVolume::TwoCopies,",
        "Some(Absent::Unasked) => NoVolume::Unasked,",
        "Some(_) if firmware == Some(true) => NoVolume::OnUsb,",
        "Some(Absent::NoGuid) if firmware.is_none() => NoVolume::BadName,",
        "Some(_) => NoVolume::Missing,",
    ]);
}

/// A command line that names another partition than the firmware's leaves neither chosen by name; the console and the record have both or the firmware's.
/// Mutants `boot-part-names-differ`, `boot-part-other-no-guid`, `boot-part-differ-chosen`, `boot-part-differ-unsaid`.
#[test]
fn two_names_choose_neither() {
    use crate::boot_part::from_cmdline;
    let text = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
    let own = from_cmdline(format!("azos.part={text}").as_bytes());
    let is_not = |line: &str| own.is_not(from_cmdline(line.as_bytes()));
    assert!(!is_not("console=ttyS0") && !is_not(&format!("azos.part={}", text.to_uppercase())), "nothing said, or the same");
    assert!(is_not("azos.part=00010203-0405-0607-0809-0a0b0c0d0e0f"));
    assert!(is_not("azos.part=9f3ad6b2-01") && is_not("azos.part="), "one with no GUID is another");
    let kernel = include_str!("../../../../../kernel/src/boot/boot_part.rs");
    let body = |name: &str| kernel.split(name).nth(1).and_then(|r| r.split("\n}\n").next()).unwrap();
    assert!(body("pub(crate) fn note(").contains("if own.is_not(said) {\n                *DIFFER.lock() = Some((partition, said));\n                Named::Unusable\n"));
    assert!(body("pub(crate) fn names_differ(").contains("DIFFER.lock().is_some()"));
    let report = body("pub(crate) fn report(");
    assert!(report.contains("|(own, _)| (own, Reason::NamesDiffer))"), "the record does not say it");
    assert!(report.contains("and azos.part= names {}\", GuidText(&guid), GuidText(&line.partition))"), "both names");
}

#[test]
fn the_loader_names_a_partition_on_the_command_line() {
    use crate::boot_part::{from_cmdline, Boot, Named};
    use azos_drv_api::partition::{guid_from_text, GuidText};
    let text = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
    let guid = guid_from_text(text.as_bytes()).unwrap();
    assert_eq!(guid[..10], [0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b], "as on the medium");
    assert_eq!(GuidText(&guid).to_string(), text);
    assert_eq!(guid_from_text(text.to_uppercase().as_bytes()), Some(guid));
    let named = |disk| Named::Partition(Boot { partition: guid, disk, function: None, port: None });
    let line = format!("console=ttyS0 azos.part={text} azos.slot=a");
    assert_eq!(from_cmdline(line.as_bytes()), named(None));
    assert_eq!(from_cmdline(format!("azos.part=x azos.part={text}\0").as_bytes()), named(None), "the last one wins");
    let disk = "00010203-0405-0607-0809-0a0b0c0d0e0f";
    assert_eq!(from_cmdline(format!("azos.disk={disk} azos.part={text}").as_bytes()), named(guid_from_text(disk.as_bytes())));
    assert_eq!(from_cmdline(format!("azos.part={text} azos.disk=9f3ad6b2").as_bytes()), named(None), "a disk that is no GUID is not named");
    assert_eq!(from_cmdline(format!("azos.disk={disk}").as_bytes()), Named::Nothing, "a disk alone names no partition");
    for none in ["", "console=ttyS0", "xazos.part=1"] {
        assert_eq!(from_cmdline(none.as_bytes()), Named::Nothing, "{none}");
    }
    // An MBR disk's `part uuid`, a cut text, a misplaced dash, no text, the GUID that names nothing.
    for bad in ["9f3ad6b2-01", &text[..35], "c12a7328f-81f-11d2-ba4b-00a0c93ec93b", "", "00000000-0000-0000-0000-000000000000"] {
        assert_eq!(from_cmdline(format!("azos.part={bad}").as_bytes()), Named::Unusable, "{bad}");
    }
}
