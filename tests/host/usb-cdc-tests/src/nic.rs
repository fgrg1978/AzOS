// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel adapter (`crates/drivers/usb-net/src/usb_net.rs`): a network function as the `NetQueue` the stack addresses, driven the way the `usb` task drives it.

use std::cell::Cell;

use azos_drv_api::net::{NetError, NetQueue};

/// A frame sent the way the table sends one outside a batch: posted, then the doorbell.
pub fn send_now<Q: NetQueue>(nic: &Q, frame: &[u8]) -> Result<usize, NetError> {
    let r = nic.post(frame);
    nic.ring();
    r
}

/// The next received frame into `buf`; its length, 0 when none waits.
pub fn recv_one<Q: NetQueue>(nic: &Q, buf: &mut [u8]) -> usize {
    let mut n = 0;
    nic.reap_rx(1, &mut |f| {
        n = f.len();
        buf[..n].copy_from_slice(f);
    });
    n
}
use azos_usb::class::cdc::State;
use azos_usb::class::{Registry, UsbClassDirect};
use azos_usb::hw::{Clock, DmaBuf, Memory};
use azos_usb_tests::devices::DevRef;
use azos_usb_tests::harness::Rig;
use azos_usb_tests::mock::{MockClock, MockMem};

use crate::fixtures::*;
use crate::net::{datagrams, eth, ncm_block};
use crate::usb_net::{Event, UsbNic};
use azos_usb::class::net::NetFunction;

thread_local! {
    static KICKS: Cell<u32> = const { Cell::new(0) };
}

fn kick() {
    KICKS.with(|k| k.set(k.get() + 1));
}

fn kicks() -> u32 {
    KICKS.with(|k| k.get())
}

/// The mock's memory and clock are `Rc`s; the adapter wants `Send` (the kernel's are). Everything here runs on the test's own thread.
pub(crate) struct SendMem(pub(crate) MockMem);
pub(crate) struct SendClock(pub(crate) MockClock);

// SAFETY: the test never moves a bench to another thread.
unsafe impl Send for SendMem {}
// SAFETY: as above.
unsafe impl Send for SendClock {}

impl Memory for SendMem {
    fn aim(&mut self, index: u8) -> Option<u64> {
        self.0.aim(index)
    }
    fn alloc_region(&self, len: usize, align: usize, mask: u64) -> Option<DmaBuf> {
        self.0.alloc_region(len, align, mask)
    }
    fn free_region(&self, b: DmaBuf) {
        self.0.free_region(b)
    }
    fn quarantine(&self) {
        self.0.quarantine()
    }
    fn enable(&self) -> bool {
        self.0.enable()
    }
    fn to_device(&self, cpu: *const u8, len: usize) {
        self.0.to_device(cpu, len)
    }
    fn from_device(&self, cpu: *const u8, len: usize) {
        self.0.from_device(cpu, len)
    }
}

impl Clock for SendClock {
    fn now_us(&self) -> u64 {
        self.0.now_us()
    }
    fn delay_us(&self, us: u32) {
        self.0.delay_us(us)
    }
}

type Cdc = azos_usb::class::cdc::CdcNet<'static, SendMem, SendClock>;
type Nic = UsbNic<Cdc>;

fn nic_over(rig: &Rig) -> Nic {
    UsbNic::new(
        azos_usb::class::cdc::CdcNet::new(SendMem(rig.hw.mem()), SendClock(rig.hw.clock()), &rig.rings[..]),
        kick,
    )
}

struct Bench {
    rig: Rig,
    nic: Nic,
    dev: DevRef,
    events: Vec<Event>,
}

impl Bench {
    fn new(dev: DevRef) -> Bench {
        let mut rig = Rig::new();
        rig.usb.set_fault_ban(true);
        let nic = nic_over(&rig);
        rig.hw.attach_root(1, dev.clone());
        let mut b = Bench { rig, nic, dev, events: vec![] };
        b.until(|b| b.events.contains(&Event::Up) || b.nic.inspect(|f| matches!(f.state(), State::Failed(_))), 3000);
        b
    }

    fn turn(&mut self) {
        let [r0, r1] = [Cdc::RULES[0], Cdc::RULES[1]];
        let (mut a, mut b) = (UsbClassDirect(self.nic.class()), UsbClassDirect(self.nic.class()));
        let mut reg = Registry::new();
        reg.register(0, r0, &mut a).unwrap();
        reg.register(1, r1, &mut b).unwrap();
        self.rig.usb.service(&mut reg);
        drop(reg);
        let e = self.nic.drive(&mut self.rig.usb);
        if e != Event::None {
            self.events.push(e);
        }
        self.rig.hw.clock().delay_us(1_000);
    }

    fn until(&mut self, mut done: impl FnMut(&mut Bench) -> bool, max: u32) {
        for _ in 0..max {
            if done(self) {
                return;
            }
            self.turn();
        }
    }

    fn run(&mut self, n: u32) {
        for _ in 0..n {
            self.turn();
        }
    }
}

/// **Canary** (`canary-give-up-uncharged`): the driver does not note the strike.
#[test]
fn a_function_given_up_on_is_charged_to_its_port_by_the_adapter() {
    let d = ncm_device(8192, 8192);
    d.borrow_mut().stall_requests.push(0x80);
    let mut b = Bench::new(d);
    assert!(b.nic.inspect(|f| matches!(f.state(), State::Failed(_))));
    b.run(50);
    assert_eq!(b.rig.usb.stats().misbehaved, 1, "once, not once per turn");
}

/// It answers after the reset. Nobody has to pull it out.
#[test]
fn given_up_nic_comes_back() {
    let d = ncm_device(8192, 8192);
    d.borrow_mut().stall_requests.push(0x80);
    let mut b = Bench::new(d.clone());
    assert!(b.nic.inspect(|f| matches!(f.state(), State::Failed(_))));
    d.borrow_mut().stall_requests.clear();
    b.until(|b| b.events.contains(&Event::Up), 5_000);
    assert_eq!(b.events, vec![Event::Up]);
    assert_eq!(b.rig.usb.stats().misbehaved, 1);
}

#[test]
fn a_function_with_a_descriptor_no_cdc_function_has_is_not_charged() {
    let mut b = Bench::new(device(2, NetFn { mac_idx: 0, ..NetFn::ecm() }.bytes(), MAC));
    assert!(b.nic.inspect(|f| matches!(f.state(), State::Failed(_))));
    b.run(50);
    assert_eq!(b.rig.usb.stats().misbehaved, 0);
}

#[test]
fn the_function_comes_up_once_and_is_a_nic() {
    let mut b = Bench::new(ecm_device());
    assert_eq!(b.events, vec![Event::Up]);
    b.run(20);
    assert_eq!(b.events, vec![Event::Up], "reported once");
    assert!(NetQueue::is_ready(&b.nic));
    assert_eq!(NetQueue::mac(&b.nic), MAC_BYTES);
}

#[test]
fn frames_go_out_and_come_in_through_the_trait_and_the_usb_task_is_woken() {
    let mut b = Bench::new(ecm_device());
    let before = kicks();
    let f = eth(98, 4);
    assert_eq!(send_now(&b.nic, &f), Ok(98));
    assert!(kicks() > before, "a queued transfer wakes the usb task");
    b.run(5);
    assert_eq!(b.dev.borrow().out_log.iter().filter(|(e, _)| *e == 2).map(|(_, d)| d.clone()).collect::<Vec<_>>(), vec![f]);
    let (x, y) = (eth(60, 1), eth(61, 2));
    b.rig.hw.inject_in(&b.dev, 1, &x);
    b.rig.hw.inject_in(&b.dev, 1, &y);
    b.run(5);
    let mut got = vec![];
    assert_eq!(NetQueue::reap_rx(&b.nic, 8, &mut |fr| got.push(fr.to_vec())), 2);
    assert_eq!(got, vec![x, y]);
    let mut buf = [0u8; 2048];
    assert_eq!(recv_one(&b.nic, &mut buf), 0, "nothing queued");
}

#[test]
fn errors_are_the_stacks_errors() {
    let mut b = Bench::new(ecm_device());
    assert_eq!(send_now(&b.nic, &[0; 4]), Err(NetError::BadLength));
    for _ in 0..azos_limits::USB_CDC_BUFS {
        send_now(&b.nic, &eth(60, 0)).unwrap();
    }
    assert_eq!(send_now(&b.nic, &eth(60, 0)), Err(NetError::QueueFull));
    b.run(5);
    assert_eq!(send_now(&b.nic, &eth(60, 0)), Ok(60));
}

#[test]
fn nothing_works_before_the_function_is_up() {
    let rig = Rig::new();
    let nic = nic_over(&rig);
    assert!(!NetQueue::is_ready(&nic));
    assert_eq!(send_now(&nic, &eth(60, 0)), Err(NetError::NotReady));
    assert_eq!(recv_one(&nic, &mut [0u8; 100]), 0);
    assert_eq!(NetQueue::mac(&nic), [0; 6]);
}

#[test]
fn an_unplugged_function_goes_down_once() {
    let mut b = Bench::new(ecm_device());
    b.rig.hw.detach_root(1);
    b.until(|b| b.events.len() >= 2, 500);
    assert_eq!(b.events, vec![Event::Up, Event::Down]);
    b.run(50);
    assert_eq!(b.events, vec![Event::Up, Event::Down]);
    assert_eq!(send_now(&b.nic, &eth(60, 0)), Err(NetError::NotReady));
    let d = ncm_device(8192, 8192);
    b.dev = d.clone();
    b.rig.hw.attach_root(1, d);
    b.until(|b| b.events.len() >= 3, 3000);
    assert_eq!(b.events, vec![Event::Up, Event::Down, Event::Up]);
}

#[test]
fn posts_between_two_rings_share_a_block() {
    let mut b = Bench::new(ncm_device(8192, 8192));
    let fs = [eth(60, 1), eth(70, 2)];
    for f in &fs {
        b.nic.post(f).unwrap();
    }
    b.run(3);
    assert!(b.dev.borrow().out_log.is_empty());
    let before = kicks();
    NetQueue::ring(&b.nic);
    assert!(kicks() > before);
    b.run(5);
    let log: Vec<Vec<u8>> = b.dev.borrow().out_log.iter().filter(|(e, _)| *e == 2).map(|(_, d)| d.clone()).collect();
    assert_eq!(log.len(), 1);
    assert_eq!(datagrams(&log[0]), fs.to_vec());
    let g = eth(80, 3);
    b.rig.hw.inject_in(&b.dev, 1, &ncm_block(0, &[&g]));
    b.run(5);
    let mut buf = [0u8; 2048];
    let n = recv_one(&b.nic, &mut buf);
    assert_eq!(&buf[..n], &g[..]);
}

/// `rx_pending` is frames reaped and not taken. Always true wakes every turn. Always false leaves a machine with no interrupt-driven NIC deaf until a TCP deadline.
#[test]
fn frames_waiting_for_the_stack_are_reported_until_they_are_taken() {
    let mut b = Bench::new(ecm_device());
    b.run(3);
    assert!(!b.nic.rx_pending(), "nothing came in");
    b.rig.hw.inject_in(&b.dev, 1, &eth(60, 1));
    b.rig.hw.inject_in(&b.dev, 1, &eth(61, 2));
    b.run(5);
    assert!(b.nic.rx_pending(), "two frames wait");
    let mut buf = [0u8; 2048];
    assert_eq!(recv_one(&b.nic, &mut buf), 60);
    assert!(b.nic.rx_pending(), "one is left");
    assert_eq!(recv_one(&b.nic, &mut buf), 61);
    assert_eq!(recv_one(&b.nic, &mut buf), 0);
    assert!(!b.nic.rx_pending(), "the stack took them all");
}

/// Its controller went before the pipes were open. The turn ends, and the detach ends the rest.
#[test]
fn turn_ends_without_the_controller() {
    use azos_usb::class::UsbClass;
    let mut rig = Rig::new();
    let nic = nic_over(&rig);
    let claim = |iface| azos_usb::Claim::new(1, iface, 1).on(1, 1).0;
    assert_eq!(nic.class().attach(claim(0), 1, 2 << 16 | 6 << 8, 0).code, azos_devif::outcome::OK);
    assert_eq!(nic.class().attach(claim(1), 1, 10 << 16, 0).code, azos_devif::outcome::OK);
    assert_eq!(nic.drive(&mut rig.usb), Event::None);
    assert!(nic.inspect(|f| f.session_wanted().is_some()));
}
