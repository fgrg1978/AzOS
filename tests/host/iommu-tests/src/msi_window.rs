// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A RISC-V device's MSI window, read the way the unit reads it: device context, MSI page table, notice.

use crate::common::{read64, TestMem};
use crate::domain::{walk, FakeUnit};
use crate::units::{cmds, riscv_model};
use azos_dma::{Direction, DmaError, DomainOps};
use azos_iommu::domain::{IoDomain, Region};
use azos_iommu::pgtable::{PtFormat, PtKind};
use azos_iommu::riscv::{self, RiscvIommu, MSI_WINDOW_BYTES};
use azos_iommu::{DomainMode, Flavour, IntrMsi, IommuError, IommuUnit, UnitHandle};
use std::cell::Cell;
use std::sync::Mutex;

const CAPS: u64 = riscv::CAP_SV39 | riscv::CAP_SV39X4 | riscv::CAP_MSI_FLAT | riscv::CAP_MSI_MRIF;
const AT: u64 = 0x2800_0000;
const FILE: [u64; 2] = [0x2800_1000, 0x2800_3000];
const DEV: u32 = 0x18;
const FMT: PtFormat = PtFormat::new(PtKind::RiscvSv, 3);
const ON: DomainMode = DomainMode::Translate { root_pa: 0x8020_0000 };

/// Queues, fault log and directory root come first, the directory's leaf with the first attach.
fn unit() -> (&'static TestMem, RiscvIommu<crate::common::FakeMmio>, u64) {
    let mem = TestMem::leak();
    let mut u = RiscvIommu::new(riscv_model(CAPS), mem).unwrap();
    u.attach(DEV, DomainMode::Block).unwrap();
    (mem, u, mem.page(3))
}

fn dc(leaf: u64, dev: u32) -> [u64; 8] {
    core::array::from_fn(|i| read64(leaf + u64::from(dev) * 64, i))
}

/// What a write of `data` at `gpa` does: the identity raised and the file it goes to. `None`: a fault.
fn raised(dc: [u64; 8], gpa: u64, data: u32) -> Option<(u32, u64)> {
    let [_, iohgatp, _, _, msiptp, mask, pattern, _] = dc;
    // The spec takes a flat MSI table under a second stage only.
    if msiptp >> 60 != 1 || iohgatp >> 60 == 0 || (gpa >> 12) & !mask != pattern & !mask {
        return None;
    }
    assert_eq!(mask & (mask + 1), 0, "low bits, so the index is the page's place in the window");
    let pte = ((msiptp & ((1 << 44) - 1)) << 12) + ((gpa >> 12) & mask) * 16;
    let (e, n) = (read64(pte, 0), read64(pte, 1));
    match (e & 1, (e >> 1) & 3) {
        (0, _) => None,
        (_, 3) => Some((data, ((e >> 10) & ((1 << 44) - 1)) << 12)),
        (_, 1) => {
            let file = ((e >> 7) & ((1 << 47) - 1)) << 9;
            assert_eq!(read64(file, 2 * (data as usize / 64) + 1) >> (data % 64) & 1, 1, "a notice may need its identity enabled");
            Some((((n >> 60 & 1) << 10 | n & 0x3ff) as u32, ((n >> 10) & ((1 << 44) - 1)) << 12))
        }
        (_, m) => panic!("MSI PTE mode {m}"),
    }
}

/// Canary `msi-data-passes`: the device names the identity, so it raises any interrupt of the hart.
#[test]
fn msi_page_raises_one_identity() {
    let (_, mut u, leaf) = unit();
    assert_eq!(u.msi_window(DEV, AT), Ok(Some(MSI_WINDOW_BYTES)));
    let (a, b) = (u.msi_route(DEV, 70, FILE[0]).unwrap(), u.msi_route(DEV, 0x405, FILE[1]).unwrap());
    u.attach(DEV, ON).unwrap();
    let dc = dc(leaf, DEV);
    for data in [a.data, 0, 1, 9, 71, 2047] {
        assert_eq!(raised(dc, a.address, data), Some((70, FILE[0])), "data {data}");
        assert_eq!(raised(dc, b.address, data), Some((0x405, FILE[1])), "data {data}");
    }
    let quiet = (0..MSI_WINDOW_BYTES / 4096).map(|p| AT + p * 4096).filter(|&p| p != a.address && p != b.address);
    assert!(quiet.into_iter().all(|p| raised(dc, p, 70).is_none()), "a page nothing was routed to");
    assert_eq!(raised(dc, AT + MSI_WINDOW_BYTES, 70), None);
}

/// A window sits on an identity second stage: PPN = GPA, so the first stage alone decides what the device reaches.
#[test]
fn msi_window_adds_identity_stage() {
    let (_, mut u, leaf) = unit();
    u.attach(DEV, ON).unwrap();
    assert_eq!([dc(leaf, DEV)[1], dc(leaf, DEV)[4]], [0, 0], "no window, no second stage");
    u.msi_window(DEV, AT).unwrap();
    u.attach(DEV, ON).unwrap();
    let d = dc(leaf, DEV);
    assert_eq!((d[0], d[1] >> 60, d[1] >> 44 & 0xffff, d[3]), (1, 8, d[2] >> 12, 0x8000_0000_0008_0200));
    let root = (d[1] & ((1 << 44) - 1)) << 12;
    assert_eq!(root % (16 << 10), 0);
    for i in [0usize, 1, 2, 2047] {
        let e = read64(root, i);
        assert_eq!((e & 0x3ff, (e >> 10) << 12), (0xd7, (i as u64) << 30), "V R W U A D and no X");
    }
    u.attach(DEV, DomainMode::Bypass).unwrap();
    assert_eq!(dc(leaf, DEV)[1..8], [0; 7]);
}

/// Canary `msi-gscid-shared`: the unit answers one device with another's MSI table.
#[test]
fn msi_windows_have_own_gscid() {
    let (_, mut u, leaf) = unit();
    let msgs = [(DEV, 70), (DEV + 1, 71)].map(|(dev, id)| {
        u.msi_window(dev, AT).unwrap();
        u.attach(dev, ON).unwrap();
        u.msi_route(dev, id, FILE[0]).unwrap()
    });
    let (a, b) = (dc(leaf, DEV), dc(leaf, DEV + 1));
    assert_ne!(a[1] >> 44 & 0xffff, b[1] >> 44 & 0xffff);
    assert_eq!((raised(a, msgs[0].address, 1), raised(b, msgs[1].address, 1)), (Some((70, FILE[0])), Some((71, FILE[0]))));
}

/// Canary `msi-unroute-kept`: an identity given back is still raised by its last function.
#[test]
fn msi_route_moves_and_goes() {
    let (mem, mut u, leaf) = unit();
    u.msi_window(DEV, AT).unwrap();
    u.attach(DEV, ON).unwrap();
    let m = u.msi_route(DEV, 70, FILE[0]).unwrap();
    assert_eq!(u.msi_route(DEV, 70, FILE[1]), Ok(m), "the device keeps its message");
    assert_eq!(raised(dc(leaf, DEV), m.address, 1), Some((70, FILE[1])));
    u.msi_unroute(DEV, 70).unwrap();
    assert_eq!(raised(dc(leaf, DEV), m.address, 1), None);
    let tag = (dc(leaf, DEV)[2] >> 12) as u16;
    let gvma = cmds(mem.page(0), 256).iter().filter(|c| **c == riscv::cmd_iotinval_gvma_gscid(tag)).count();
    assert_eq!(gvma, 4, "with the attach, the first route, the move and the end");
    assert_eq!(u.msi_route(DEV, 71, FILE[0]).unwrap(), m, "the page is free again");
}

#[test]
fn unroute_preserves_other_requester() {
    let (_, mut u, leaf) = unit();
    for dev in [DEV, DEV + 1] {
        u.msi_window(dev, AT).unwrap();
        u.attach(dev, ON).unwrap();
        u.msi_route(dev, 70, FILE[0]).unwrap();
    }
    u.msi_unroute(DEV, 70).unwrap();
    assert_eq!(raised(dc(leaf, DEV), AT, 1), None);
    assert_eq!(raised(dc(leaf, DEV + 1), AT, 1), Some((70, FILE[0])));
}

#[test]
fn msi_window_needs_the_unit() {
    let asked = |caps: u64, at| {
        let mut u = RiscvIommu::new(riscv_model(caps), TestMem::leak()).unwrap();
        let window = u.msi_window(DEV, at);
        assert_eq!(u.msi_route(DEV, 70, FILE[0]).is_ok(), window == Ok(Some(MSI_WINDOW_BYTES)));
        window
    };
    assert_eq!(asked(CAPS, AT), Ok(Some(MSI_WINDOW_BYTES)));
    for without in [riscv::CAP_MSI_MRIF, riscv::CAP_MSI_FLAT, riscv::CAP_SV39X4] {
        assert_eq!(asked(CAPS & !without, AT), Ok(None), "it makes none, which is no failure");
    }
    assert!(asked(CAPS, AT + 4096).is_err(), "the unit compares the address without the window's bits");
    let (_, mut u, _) = unit();
    u.msi_window(DEV, AT).unwrap();
    assert!([(0, FILE[0]), (2048, FILE[0]), (70, FILE[0] + 4)].iter().all(|&(id, f)| u.msi_route(DEV, id, f).is_err()));
}

/// Canary `msi-window-stolen`: a device still translating loses its table to the next one, whose interrupts it then raises.
#[test]
fn msi_table_reused_only_idle() {
    let (_, mut u, _) = unit();
    let n = azos_iommu::TAGS as u32;
    for dev in 0..n {
        u.msi_window(0x20 + dev, AT).unwrap();
        u.attach(0x20 + dev, ON).unwrap();
    }
    assert!(u.msi_window(0x20 + n, AT).is_err(), "every one translates");
    u.msi_route(0x20, 70, FILE[0]).unwrap();
    u.attach(0x20, DomainMode::Block).unwrap();
    assert!(u.msi_window(0x20 + n, AT).is_err(), "its messages may still be routed");
    u.msi_unroute(0x20, 70).unwrap();
    assert_eq!(u.msi_window(0x20 + n, AT), Ok(Some(MSI_WINDOW_BYTES)));
    assert!(u.msi_route(0x20, 71, FILE[0]).is_err(), "the first has none now");
    assert!(u.msi_window(0x20, AT).is_err(), "nor does it take back one whose attach is to come");
}

/// The bits by hand: MRIF at 0x8030_0000, identity 0x405 (bit 60 and 5) to the file at 0x2800_1000 (page 0x2_8001 at bit 10).
#[test]
fn msi_pte_vector() {
    assert_eq!(riscv::msi_pte(0x8030_0000, 0x2800_1000, 0x405), [0x200c_0003, 0x1000_0000_0a00_0405]);
}

/// A unit that says, at each order, whether the domain has the doorbell mapped by then and which devices translate with a window.
struct Watched {
    unit: Mutex<RiscvIommu<crate::common::FakeMmio>>,
    tables: &'static TestMem,
    leaf: u64,
    log: Mutex<Vec<(&'static str, u32, bool, [bool; 2])>>,
}

impl Watched {
    fn leak() -> &'static Watched {
        let (_, unit, leaf) = unit();
        Box::leak(Box::new(Watched { unit: Mutex::new(unit), tables: TestMem::leak(), leaf, log: Mutex::default() }))
    }
    fn note(&self, what: &'static str, dev: u32) {
        let windowed = [DEV, DEV + 1].map(|d| dc(self.leaf, d)[0] == 1 && dc(self.leaf, d)[4] != 0);
        self.log.lock().unwrap().push((what, dev, self.open(AT), windowed));
    }
    /// Of the group's table: a domain of [`kernel_domain`] has one of its own.
    fn open(&self, page: u64) -> bool {
        self.tables.count() != 0 && walk(self.tables, FMT, page).is_some_and(|w| w.0 == page && w.1.write)
    }
    fn group(&'static self) -> IoDomain<4> {
        let d = IoDomain::new(DEV, Flavour::Riscv, FMT, self, self.tables, true).unwrap();
        d.with_members(&[DEV, DEV + 1]).unwrap()
    }
    fn bell(&self, dev: u32) -> Result<Option<Region>, IommuError> {
        Ok(self.unit.lock().unwrap().msi_window(dev, AT)?.map(|len| Region::doorbell(AT, len as usize)))
    }
}

impl UnitHandle for Watched {
    fn attach(&self, dev: u32, mode: DomainMode) -> Result<(), IommuError> {
        self.unit.lock().unwrap().attach(dev, mode)?;
        self.note("attach", dev);
        Ok(())
    }
    fn flush(&self, dev: u32) -> Result<(), IommuError> {
        self.unit.lock().unwrap().flush(dev)?;
        self.note("flush", dev);
        Ok(())
    }
    fn poll_faults(&self, _: &mut dyn FnMut(azos_iommu::DmaFault)) -> usize {
        0
    }
    fn msi_window(&self, dev: u32, at: u64) -> Result<Option<u64>, IommuError> {
        self.unit.lock().unwrap().msi_window(dev, at)
    }
    fn msi_route(&self, dev: u32, id: u32, file: u64) -> Result<IntrMsi, IommuError> {
        self.unit.lock().unwrap().msi_route(dev, id, file)
    }
}

/// The unit the doorbells of [`kernel_domain`] ask, one a test thread.
fn bell_of_thread(dev: u32) -> Result<Option<Region>, IommuError> {
    UNIT.with(|u| u.get().unwrap().bell(dev))
}

thread_local! {
    static UNIT: Cell<Option<&'static Watched>> = const { Cell::new(None) };
}

/// The domain the boot makes for a kernel driver.
fn kernel_domain(w: &'static Watched, dev: u32) -> IoDomain<4> {
    UNIT.set(Some(w));
    w.unit.lock().unwrap().attach(dev, DomainMode::Block).unwrap();
    IoDomain::new(dev, Flavour::Riscv, FMT, w, TestMem::leak(), true).unwrap().with_doorbells(bell_of_thread, false)
}

/// Every write a device can make in the window, and what it raises.
fn reachable(w: &Watched, dev: u32) -> Vec<(u32, u64)> {
    let dc = dc(w.leaf, dev);
    let mut all: Vec<_> = (0..MSI_WINDOW_BYTES / 4096)
        .flat_map(|p| [0, 1, 70, 71, 2047].map(|data| raised(dc, AT + p * 4096, data)))
        .flatten()
        .collect();
    all.sort();
    all.dedup();
    all
}

/// Two disks of the kernel, the rings mapped before the message as drivers do. Mutant `kernel-message-raw`: the driver is told the
/// interrupt file, where its device raises any identity.
#[test]
fn kernel_devices_raise_only_own() {
    let w = Watched::leak();
    let (mut a, mut b) = (kernel_domain(w, DEV), kernel_domain(w, DEV + 1));
    a.map(0x8000_0000, 0x1000, Direction::Bidirectional).unwrap();
    let first = a.message((FILE[0], 70)).unwrap();
    assert_eq!(w.unit.lock().unwrap().attach(DEV + 2, DomainMode::Block), Ok(()), "others are placed between the two");
    let second = b.message((FILE[0], 71)).unwrap();
    a.enable().unwrap();
    b.enable().unwrap();
    assert_eq!((reachable(w, DEV), reachable(w, DEV + 1)), (vec![(70, FILE[0])], vec![(71, FILE[0])]));
    assert_eq!(raised(dc(w.leaf, DEV), first.0, first.1), Some((70, FILE[0])));
    assert_eq!(raised(dc(w.leaf, DEV + 1), second.0, second.1), Some((71, FILE[0])));

    // Its vector follows a CPU: the device's own words stay.
    assert_eq!(a.message((FILE[1], 70)), Ok(first));
    assert_eq!(reachable(w, DEV), [(70, FILE[1])]);
    assert_eq!(a.message((AT + 4 * MSI_WINDOW_BYTES, 70)), Ok(first), "a file past the window too");
    w.unit.lock().unwrap().msi_unroute(DEV, 70).unwrap();
    assert!(reachable(w, DEV).is_empty(), "the identity can be another's");
}

/// Mutant `enable-without-window`: a driver gave up, its device's window went to another, and the pages under it are still mapped.
#[test]
fn lost_window_stops_the_enable() {
    let w = Watched::leak();
    let mut d = kernel_domain(w, DEV);
    d.message((FILE[0], 70)).unwrap();
    {
        let mut u = w.unit.lock().unwrap();
        u.msi_unroute(DEV, 70).unwrap();
        u.attach(DEV, DomainMode::Block).unwrap();
        assert!((0x20..0x2000).any(|other| u.msi_window(other, AT).is_err()), "every window is another device's");
    }
    assert_eq!((d.enable(), d.message((FILE[0], 70))), (Err(DmaError::Iommu), Err(DmaError::Iommu)));
    assert_eq!(dc(w.leaf, DEV)[3], 0, "it does not translate");
}

/// Mutant `window-refusal-raw`: a device left without a window is told the interrupt file.
#[test]
fn no_window_left_no_message() {
    let w = Watched::leak();
    let refused = |_: u32| Err(IommuError::NoMemory);
    let mut d = kernel_domain(w, DEV).with_doorbells(refused, false);
    assert_eq!(d.message((FILE[0], 70)), Err(DmaError::Iommu));
    assert_eq!(w.group().with_doorbells(bell_of_thread, false).message((FILE[0], 70)), Err(DmaError::Iommu), "whose of the group");
    let mut bare = kernel_domain(w, DEV).with_doorbells(|_| Ok(None), false);
    assert_eq!(bare.message((FILE[0], 70)), Ok((FILE[0], 70)), "a unit that makes none");
}

/// A unit that makes no windows under a level that holds every device: the message is refused, no page of an interrupt file is
/// mapped, and the domain still serves a driver that polls. Where the unit makes them nothing changes.
///
/// Mutants `unheld-message-told`, `unheld-refusal-everywhere`.
#[test]
fn unheld_device_gets_no_message() {
    let w = Watched::leak();
    UNIT.set(Some(w));
    let tables = TestMem::leak();
    let open = |page| tables.count() != 0 && walk(tables, FMT, page).is_some();
    let mut d: IoDomain<4> = IoDomain::new(DEV, Flavour::Riscv, FMT, w, tables, true).unwrap().with_doorbells(|_| Ok(None), true);
    let ring = d.map(0x8000_0000, 0x1000, Direction::Bidirectional).unwrap();
    assert_eq!([d.message((FILE[0], 70)), d.message((FILE[0], 70))], [Err(DmaError::Iommu); 2]);
    assert_eq!(d.enable(), Ok(()));
    assert_eq!((open(FILE[0]), open(ring.0)), (false, true), "the rings and nothing else");
    assert_eq!(d.message((FILE[0], 70)), Err(DmaError::Iommu), "nor once it runs");

    let mut held = kernel_domain(w, DEV + 1).with_doorbells(bell_of_thread, true);
    assert_ne!(held.message((FILE[0], 70)).unwrap().0, FILE[0]);
    held.enable().unwrap();
    assert_eq!(reachable(w, DEV + 1), [(70, FILE[0])]);
}

/// Canaries `doorbell-not-attached` and `doorbell-before-attach`: the pages of the window are those of the interrupt files, so a
/// device that sees them before its window writes any identity of a hart.
#[test]
fn group_windows_before_doorbell() {
    let w = Watched::leak();
    let mut d = w.group();
    d.enable().unwrap();
    d.open_doorbells(|dev| w.bell(dev)).unwrap();
    d.open_doorbells(|dev| w.bell(dev)).unwrap();
    let (a, b) = (DEV, DEV + 1);
    assert_eq!(*w.log.lock().unwrap(), [
        ("attach", a, false, [false, false]),
        ("attach", b, false, [false, false]),
        ("attach", a, false, [true, false]),
        ("attach", b, false, [true, true]),
        ("flush", a, true, [true, true]),
        ("flush", b, true, [true, true]),
    ]);
}

/// Canary `doorbell-some-members`: a member without a window reaches the interrupt files behind the other's.
/// Canary `doorbell-failure-skipped`: a unit out of windows reads as one that makes none.
#[test]
fn group_doorbell_all_or_none() {
    for enabled in [false, true] {
        for second in [Err(IommuError::NoMemory), Ok(None)] {
            let w = Watched::leak();
            let mut d = w.group();
            if enabled {
                d.enable().unwrap();
            }
            let orders = w.log.lock().unwrap().len();
            assert_eq!(d.open_doorbells(|dev| if dev == DEV { w.bell(dev) } else { second }), Err(DmaError::Iommu));
            assert_eq!((w.log.lock().unwrap().len(), w.open(AT)), (orders, false), "nothing was attached or mapped");
        }
        let w = Watched::leak();
        let mut d = w.group();
        assert_eq!((d.open_doorbells(|_| Ok(None)), w.open(AT)), (Ok(()), false), "a unit that makes none");
        assert_eq!(d.open_doorbells(|_| Err(IommuError::NoMemory)), Err(DmaError::Iommu), "one that makes them and had none left");
    }
}

/// Canary `doorbell-on-live`: a domain whose window failed takes it at a later map, and its device is attached again mid-transfer.
#[test]
fn live_domain_takes_no_doorbell() {
    let w = Watched::leak();
    let mut d = w.group();
    d.enable().unwrap();
    let bus = d.map(0x8000_0000, 0x1000, Direction::Bidirectional).unwrap();
    let orders = w.log.lock().unwrap().len();
    assert_eq!(d.open_doorbells(|dev| w.bell(dev)), Err(DmaError::Iommu));
    assert_eq!((w.log.lock().unwrap().len(), w.open(AT), w.open(0x8000_0000)), (orders, false, true), "it goes on as it was");
    d.unmap(bus, 0x1000).unwrap();
    assert_eq!(d.open_doorbells(|dev| w.bell(dev)), Ok(()), "idle again, it takes it");
}

/// Canary `doorbell-kept-on-error`: pages of a doorbell the unit did not confirm stay in the table.
#[test]
fn doorbell_outlives_driver_maps() {
    let new = || {
        let (mem, u) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
        let mut d: IoDomain<4> = IoDomain::new(DEV, Flavour::Riscv, u.fmt, u, mem, true).unwrap();
        d.enable().unwrap();
        let open = move || [AT, AT + 0x1000, AT + 0x2000].map(|p| walk(mem, u.fmt, p).is_some_and(|w| w.0 == p && w.1.write));
        (u, d, open)
    };
    let bell = |_: u32| Ok(Some(Region::doorbell(AT, 0x2000)));
    let (_, mut d, open) = new();
    d.open_doorbells(bell).unwrap();
    assert!(d.is_empty(), "it is no mapping of a driver's");
    let bus = d.map(AT, 0x3000, Direction::FromDevice).unwrap();
    d.unmap(bus, 0x3000).unwrap();
    assert_eq!(open(), [true, true, false]);

    let (u, mut d, open) = new();
    u.refuse_attach.lock().unwrap().push(DEV);
    assert_eq!((d.open_doorbells(bell), open()), (Err(DmaError::Iommu), [false; 3]));
    assert!(!d.is_empty(), "so it is not handed out");

    let (u, mut d, open) = new();
    *u.fail_flushes.lock().unwrap() = 1;
    assert_eq!((d.open_doorbells(bell), open()), (Err(DmaError::Iommu), [false; 3]));
    assert!(!d.is_empty(), "so it is not handed out");
}

/// Canary `raw-message-in-window`: a kernel driver after ring 3 writes its own message where the window raises ring 3's.
#[test]
fn raw_message_refused_in_window() {
    let (mem, u) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let with = |len| {
        let mut d: IoDomain<4> = IoDomain::new(DEV, Flavour::Riscv, u.fmt, u, mem, true).unwrap();
        d.open_doorbells(|_| Ok(Some(Region::doorbell(AT, len)))).unwrap();
        d
    };
    let mut d = with(MSI_WINDOW_BYTES as usize);
    assert_eq!([d.allow_msi(AT), d.allow_msi(FILE[1])], [Err(DmaError::BadRange); 2]);
    assert_eq!(d.allow_msi(AT + MSI_WINDOW_BYTES), Ok(()));
    assert_eq!(with(0x1000).allow_msi(AT + 0x40), Ok(()), "an ITS has one page for every driver");
}
