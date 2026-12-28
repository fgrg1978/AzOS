// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! virtio-iommu against a device that keeps its own books from the bytes of the requests: which domain an endpoint is in and what is mapped there.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use azos_dma::{Direction, DomainOps};
use azos_iommu::domain::IoDomain;
use azos_iommu::virtio::{self, config, Limits, Queues, Request, VirtioIommu, FAULT_BYTES};
use azos_iommu::{DmaFault, DomainMode, FaultKind, Flavour, IommuError, IommuUnit, Perm, UnitHandle, PAGE};

use crate::common::TestMem;

const NIC: u32 = 0x18;
const DISK: u32 = 0x20;
const PA: u64 = 0x8000_0000;
const RW: Perm = Perm { read: true, write: true };

/// `(first, last) -> (pa, flags)` of one domain.
type Maps = BTreeMap<(u64, u64), (u64, u32)>;

#[derive(Default)]
struct Books {
    domains: BTreeMap<u32, Maps>,
    /// Endpoint to `(domain, passes)`.
    endpoints: BTreeMap<u32, (u32, bool)>,
    waiting: Vec<Vec<u8>>,
    faults: Vec<[u8; FAULT_BYTES]>,
    batches: usize,
    silent: bool,
    refuse_maps: bool,
}

#[derive(Clone, Default)]
struct Device(Arc<Mutex<Books>>);

/// Requests the queue holds.
const ROOM: usize = 4;

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

impl Books {
    /// The device's side of `struct virtio_iommu_req_*`: offsets of the specification, not the driver's encoder.
    fn execute(&mut self, r: &[u8]) -> u8 {
        let domain = le32(r, 4);
        match r[0] {
            1 => {
                assert_eq!(r.len(), 20, "attach without its tail");
                let endpoint = le32(r, 8);
                self.domains.entry(domain).or_default();
                self.endpoints.insert(endpoint, (domain, le32(r, 12) & 1 != 0));
                let used: Vec<u32> = self.endpoints.values().map(|e| e.0).collect();
                self.domains.retain(|d, _| used.contains(d));
                0
            }
            3 => {
                assert_eq!(r.len(), 36, "map without its tail");
                let (range, pa, flags) = ((le64(r, 8), le64(r, 16)), le64(r, 24), le32(r, 32));
                let Some(maps) = self.domains.get_mut(&domain).filter(|_| !self.refuse_maps) else { return 6 };
                if (range.1 + 1) % PAGE != 0 || maps.keys().any(|k| k.0 <= range.1 && range.0 <= k.1) {
                    return 4;
                }
                maps.insert(range, (pa, flags));
                0
            }
            4 => {
                assert_eq!(r.len(), 28, "unmap without its tail");
                let range = (le64(r, 8), le64(r, 16));
                let Some(maps) = self.domains.get_mut(&domain) else { return 6 };
                if maps.keys().any(|k| (k.0 < range.0 && range.0 <= k.1) || (k.0 <= range.1 && range.1 < k.1)) {
                    return 5;
                }
                maps.retain(|k, _| k.1 < range.0 || range.1 < k.0);
                0
            }
            _ => 2,
        }
    }
}

impl Queues for Device {
    fn post(&mut self, request: &Request) -> bool {
        let mut b = self.0.lock().unwrap();
        let room = b.waiting.len() < ROOM;
        if room {
            b.waiting.push(request.as_bytes().to_vec());
        }
        room
    }
    /// The device may take the requests of one batch in any order: the last first here.
    fn finish(&mut self, status: &mut dyn FnMut(u8)) -> bool {
        let mut b = self.0.lock().unwrap();
        if b.silent {
            return false;
        }
        let waiting = core::mem::take(&mut b.waiting);
        b.batches += usize::from(!waiting.is_empty());
        waiting.iter().rev().for_each(|r| status(b.execute(r)));
        true
    }
    fn fault(&mut self) -> Option<[u8; FAULT_BYTES]> {
        self.0.lock().unwrap().faults.pop()
    }
}

struct Shared(Mutex<VirtioIommu<Device>>);

impl UnitHandle for Shared {
    fn attach(&self, dev: u32, mode: DomainMode) -> Result<(), IommuError> {
        self.0.lock().unwrap().attach(dev, mode)
    }
    fn flush(&self, dev: u32) -> Result<(), IommuError> {
        self.0.lock().unwrap().flush(dev)
    }
    fn poll_faults(&self, sink: &mut dyn FnMut(DmaFault)) -> usize {
        self.0.lock().unwrap().poll_faults(sink)
    }
    fn holds_mappings(&self) -> bool {
        self.0.lock().unwrap().holds_mappings()
    }
    fn page(&self, dev: u32, iova: u64, was: bool, to: Option<(u64, Perm)>) -> Result<(), IommuError> {
        self.0.lock().unwrap().page(dev, iova, was, to)
    }
}

const FEATURES: u64 = virtio::F_MAP_UNMAP | virtio::F_BYPASS_CONFIG;

fn limits(features: u64) -> Limits {
    Limits::read(features, |at| if at < 8 { [0xFFFF_F000, 0xFFFF_FFFF][at as usize / 4] } else { 0 }).unwrap()
}

fn unit(features: u64) -> (&'static Shared, Device) {
    let device = Device::default();
    (Box::leak(Box::new(Shared(Mutex::new(VirtioIommu::new(device.clone(), limits(features)))))), device)
}

fn domain<const N: usize>(unit: &'static Shared) -> IoDomain<N> {
    let fmt = unit.0.lock().unwrap().pt_format();
    IoDomain::new(NIC, Flavour::Virtio, fmt, unit, TestMem::leak(), true).unwrap()
}

/// What the device lets `endpoint` do at `iova`: the physical address and the flags.
fn reaches(d: &Device, endpoint: u32, iova: u64) -> Option<(u64, u32)> {
    let b = d.0.lock().unwrap();
    let (domain, passes) = *b.endpoints.get(&endpoint)?;
    if passes {
        return Some((iova, 3));
    }
    b.domains.get(&domain)?.iter().find(|(k, _)| k.0 <= iova && iova <= k.1).map(|(k, v)| (v.0 + (iova - k.0), v.1))
}

/// The bytes of each request, from the field offsets of `virtio_iommu.h`.
///
/// **Mutation.** `virtio-iommu-end-exclusive`: the last page of every mapping would be a byte too long.
#[test]
fn requests_match_the_layout() {
    assert_eq!(Request::attach(7, NIC, true).as_bytes(), [1, 0, 0, 0, 7, 0, 0, 0, 0x18, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
    let (unit, d) = unit(FEATURES);
    unit.attach(NIC, DomainMode::Translate { root_pa: 0x1000 }).unwrap();
    unit.page(NIC, 0x5000, false, Some((PA, Perm { read: false, write: true }))).unwrap();
    let mut map = vec![3, 0, 0, 0, 2, 0, 0, 0];
    map.extend(0x5000u64.to_le_bytes());
    map.extend(0x5FFFu64.to_le_bytes());
    map.extend(PA.to_le_bytes());
    map.extend(2u32.to_le_bytes());
    assert_eq!(d.0.lock().unwrap().waiting, [map]);
}

/// The driver maps before it enables: the device is told all of it then, and what comes after as it comes.
///
/// **Mutation.** `virtio-iommu-early-maps-lost`.
#[test]
fn enable_tells_what_was_mapped() {
    let (unit, d) = unit(FEATURES);
    let mut dom: IoDomain<8> = domain(unit);
    dom.map(PA, 6 * PAGE as usize, Direction::ToDevice).unwrap();
    // The same page for writing too: one page of the device's, with both rights.
    let page = dom.map(PA + 5 * PAGE, 64, Direction::FromDevice).unwrap();
    assert_eq!(reaches(&d, NIC, PA), None);
    dom.enable().unwrap();
    assert_eq!([0, 4, 5, 6].map(|i| reaches(&d, NIC, PA + i * PAGE)), [Some((PA, 1)), Some((PA + 4 * PAGE, 1)), Some((PA + 5 * PAGE, 3)), None]);
    dom.unmap(page, 64).unwrap();
    assert_eq!(reaches(&d, NIC, PA + 5 * PAGE), Some((PA + 5 * PAGE, 1)), "the right to write is gone with its mapping");
    let late = dom.map(PA + 0x10_0000, 1, Direction::FromDevice).unwrap();
    assert_eq!(reaches(&d, NIC, PA + 0x10_0000).map(|r| r.1), Some(2));
    let read = dom.map(PA + 0x10_0000 + 8, 1, Direction::ToDevice).unwrap();
    assert_eq!(reaches(&d, NIC, PA + 0x10_0000).map(|r| r.1), Some(3), "a page that was only written gains the right to be read");
    dom.unmap(read, 1).unwrap();
    dom.unmap(late, 1).unwrap();
    assert_eq!(reaches(&d, NIC, PA + 0x10_0000), None);
}

/// A page that changes is unmapped and mapped again. The device may run one batch in any order, so the unmap is waited for.
///
/// **Mutation.** `virtio-iommu-overtake`.
// covers: CONFIG_IOMMU_VIRTIO test
#[test]
fn map_waits_for_the_unmap() {
    let (unit, d) = unit(FEATURES);
    unit.attach(NIC, DomainMode::Translate { root_pa: 0x1000 }).unwrap();
    unit.page(NIC, 0x5000, false, Some((PA, RW))).unwrap();
    unit.flush(NIC).unwrap();
    unit.page(NIC, 0x5000, true, None).unwrap();
    unit.page(NIC, 0x5000, false, Some((PA + PAGE, RW))).unwrap();
    unit.flush(NIC).unwrap();
    assert_eq!(reaches(&d, NIC, 0x5000), Some((PA + PAGE, 3)));
}

/// Blocked is a domain with nothing in it, not no domain; passing is one of its own; and a device that cannot pass is not asked to.
#[test]
fn modes_are_domains() {
    let (unit, d) = unit(FEATURES);
    unit.attach(NIC, DomainMode::Bypass).unwrap();
    assert_eq!(reaches(&d, NIC, 0x1234), Some((0x1234, 3)));
    unit.attach(NIC, DomainMode::Block).unwrap();
    unit.attach(DISK, DomainMode::Translate { root_pa: 0x1000 }).unwrap();
    unit.page(DISK, 0, false, Some((PA, RW))).unwrap();
    unit.page(NIC, 0, false, Some((PA, RW))).unwrap();
    unit.flush(DISK).unwrap();
    assert_eq!((reaches(&d, NIC, 0), reaches(&d, DISK, 0)), (None, Some((PA, 3))));
    assert!(d.0.lock().unwrap().endpoints.contains_key(&NIC), "in the empty domain");
    let (plain, _) = self::unit(virtio::F_MAP_UNMAP);
    assert!(matches!(plain.attach(NIC, DomainMode::Bypass), Err(IommuError::Unsupported(_))));
}

/// Endpoints of one table share a domain; another table gets another, and an emptied one starts empty.
#[test]
fn one_root_is_one_domain() {
    let (unit, d) = unit(FEATURES);
    for dev in [NIC, DISK] {
        unit.attach(dev, DomainMode::Translate { root_pa: 0x1000 }).unwrap();
    }
    unit.page(NIC, 0x5000, false, Some((PA, RW))).unwrap();
    unit.flush(NIC).unwrap();
    assert_eq!(reaches(&d, DISK, 0x5000), Some((PA, 3)));
    unit.attach(DISK, DomainMode::Translate { root_pa: 0x2000 }).unwrap();
    assert_eq!((reaches(&d, DISK, 0x5000), reaches(&d, NIC, 0x5000)), (None, Some((PA, 3))));
    unit.attach(NIC, DomainMode::Block).unwrap();
    unit.attach(NIC, DomainMode::Translate { root_pa: 0x1000 }).unwrap();
    assert_eq!(reaches(&d, NIC, 0x5000), None);
}

/// A refused request fails the map that made it, and a device that says nothing fails the unmap, which keeps the frame.
#[test]
fn refusal_reaches_the_driver() {
    let (unit, d) = unit(FEATURES);
    let mut dom: IoDomain<8> = domain(unit);
    dom.enable().unwrap();
    d.0.lock().unwrap().refuse_maps = true;
    assert!(dom.map(PA, 1, Direction::ToDevice).is_err());
    d.0.lock().unwrap().refuse_maps = false;
    let bus = dom.map(PA, 1, Direction::ToDevice).unwrap();
    d.0.lock().unwrap().silent = true;
    assert!(dom.unmap(bus, 1).is_err());
    assert!(!dom.is_empty());
}

/// One wait for a batch, not one for each page.
#[test]
fn pages_go_in_batches() {
    let (unit, d) = unit(FEATURES);
    let mut dom: IoDomain<8> = domain(unit);
    dom.enable().unwrap();
    let before = d.0.lock().unwrap().batches;
    dom.map(PA, 8 * PAGE as usize, Direction::ToDevice).unwrap();
    assert_eq!(d.0.lock().unwrap().batches - before, 8 / ROOM);
}

#[test]
fn limits_bound_the_unit() {
    let read = |features: u64, words: [u32; 10]| Limits::read(features, |at| words[at as usize / 4]);
    let all = virtio::WANTED;
    let l = read(all, [0xFFFF_F000, 0, 0, 0, 0xFFFF_FFFF, 0xF, 5, 9, 0, 1]).unwrap();
    assert_eq!((l.input_end, l.domains), (0xF_FFFF_FFFF, (5, 9)));
    assert!(read(all, [0xFFFF_0000, 0, 0, 0, 0, 0, 0, 9, 0, 0]).is_none(), "pages of 64 KiB");
    assert!(read(all & !virtio::F_MAP_UNMAP, [0x1000, 0, 0, 0, 0, 0, 0, 9, 0, 0]).is_none());
    assert!(read(all, [0x1000, 0, 0, 0, 0, 0, 3, 5, 0, 0]).is_some());
    assert!(read(all, [0x1000, 0, 0, 0, 0, 0, 3, 4, 0, 0]).is_none(), "no domain left for a device");
    assert_eq!((config::INPUT_END, config::DOMAIN_FIRST, config::BYPASS), (16, 24, 36));
}

#[test]
fn fault_says_who_and_where() {
    let mut f = [0u8; FAULT_BYTES];
    (f[0], f[5], f[8]) = (2, 1, 0x18);
    f[16..].copy_from_slice(&0x1_2345_6000u64.to_le_bytes());
    assert_eq!(virtio::fault(&f), DmaFault { device_id: NIC, fault_addr: 0x1_2345_6000, kind: FaultKind::UnmappedIova });
    (f[0], f[5]) = (1, 0);
    assert_eq!(virtio::fault(&f), DmaFault { device_id: NIC, fault_addr: 0, kind: FaultKind::BadDeviceEntry });
}
