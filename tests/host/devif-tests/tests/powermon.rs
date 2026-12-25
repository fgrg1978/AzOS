// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Both hosts agree, which is what lets one caller serve either placement.

use azos_devif::powermon::{Record, ENDPOINT, ENDPOINT_NAME, RECORD_BYTES};
use azos_devif::{outcome, Out, PowerMon, PowerMonCall, PowerMonClient, PowerMonDirect, PowerMonIdl, PowerMonPlaced, PowerStats, Sample, POWERMON_ID};
use azos_idl::{header, MsgDesc, Result as IdlResult, Transport};
use azos_ina219::{Bus, Calibration, Ina219, Monitor};
use std::cell::{Cell, RefCell};

const CAL: Calibration = Calibration::of(100_000, 3_200).unwrap();

/// An INA219 that reads 7400 mV and 1500 mA.
struct Fake;
impl Bus for Fake {
    fn write(&mut self, _data: &[u8]) -> bool {
        true
    }
    fn read(&mut self, reg: u8, buf: &mut [u8]) -> bool {
        let raw: u16 = match reg {
            0x02 => ((7400 / 4) << 3) | 2,
            0x04 => 15000,
            _ => 0,
        };
        buf.copy_from_slice(&raw.to_be_bytes());
        true
    }
}

fn sampled() -> Ina219 {
    let mut chip = Ina219::new(CAL);
    assert!(chip.init(&mut Fake));
    chip.poll(&mut Fake, 1_000);
    chip.poll(&mut Fake, 101_000);
    chip
}

struct KernelHost(Ina219);
impl PowerMon for KernelHost {
    fn read(&mut self) -> Out<Sample> {
        Monitor { chip: &self.0, acq_ns: 42 }.read()
    }
    fn stats(&mut self) -> Out<PowerStats> {
        Monitor { chip: &self.0, acq_ns: 42 }.stats()
    }
}

/// Ring-3 host as `ina_drv` builds it: the same chip logic behind the generated dispatcher.
struct Ring3Host(Ina219);
impl PowerMon for Ring3Host {
    fn read(&mut self) -> Out<Sample> {
        Monitor { chip: &self.0, acq_ns: 42 }.read()
    }
    fn stats(&mut self) -> Out<PowerStats> {
        Monitor { chip: &self.0, acq_ns: 42 }.stats()
    }
}

struct Loop<'a> {
    server: &'a RefCell<Ring3Host>,
    sent: Cell<u32>,
    last: RefCell<MsgDesc>,
}
impl Transport for &Loop<'_> {
    fn call(&self, msg: &mut MsgDesc) -> IdlResult {
        self.sent.set(self.sent.get() + 1);
        let req = *msg;
        *self.last.borrow_mut() = req;
        let _ = PowerMonIdl::dispatch(&mut *self.server.borrow_mut(), &req, msg);
        Ok(())
    }
}

fn record(s: &Sample) -> [u8; RECORD_BYTES] {
    let mut b = [0u8; RECORD_BYTES];
    assert_eq!(s.copy_to(&mut b), RECORD_BYTES);
    b
}

/// **Canary.** Drop `#[idempotent]` from `stats`: red.
#[test]
fn the_op_table_is_the_trait_and_every_op_may_be_asked_again() {
    let names: Vec<&str> = PowerMonIdl::OPS.iter().map(|o| o.name).collect();
    assert_eq!(names, ["read", "stats"]);
    for o in PowerMonIdl::OPS {
        assert!(o.idempotent() && o.retry_safe(), "{} may not be retried", o.name);
    }
    assert_eq!(PowerMonIdl::ID, POWERMON_ID);
}

/// The same calls give the same record whether the chip logic is in this address space or behind a message.
/// **Canary.** Make `Ring3Host::read` add one to the record's first byte: red (the ring-3 answer is no longer the kernel's).
#[test]
fn the_placed_stub_reads_the_same_sample_in_either_host() {
    let mut direct: PowerMonPlaced<KernelHost, &Loop> = PowerMonPlaced::Direct(PowerMonDirect(KernelHost(sampled())));
    let kernel = direct.read().unwrap();

    let host = RefCell::new(Ring3Host(sampled()));
    let lp = Loop { server: &host, sent: Cell::new(0), last: RefCell::new(MsgDesc::default()) };
    let mut ep: PowerMonPlaced<KernelHost, &Loop> = PowerMonPlaced::Endpoint(PowerMonClient::new(&lp));
    let ring3 = ep.read().unwrap();

    assert!(kernel.is_ok() && ring3.is_ok());
    assert_eq!(record(&ring3.value), record(&kernel.value), "the same record from either host");
    assert_eq!(ring3.value.acq_ns, kernel.value.acq_ns);
    let rec = Record::decode(&record(&kernel.value)).unwrap();
    assert_eq!((rec.voltage_mv, rec.current_ma), (7400, 1500));

    assert_eq!(ep.stats().unwrap(), direct.stats().unwrap(), "the same counters from either host");
    assert_eq!(lp.sent.get(), 2, "one message per call");
}

/// The bytes are the ABI's, a current into the source keeps its sign, and a record of another length is none.
#[test]
fn power_record_keeps_its_sign() {
    use azos_abi::sensor_sample::power_record as at;
    let r = Record { voltage_mv: 0x0102_0304, current_ma: -500, charge_mah: -2, epoch: 0x0506_0708, overrange: true };
    let b = r.encode();
    assert_eq!(b[at::VOLTAGE_MV..][..4], [4, 3, 2, 1]);
    assert_eq!(b[at::CURRENT_MA..][..4], (-500i32).to_le_bytes());
    assert_eq!(b[at::EPOCH..][..4], [8, 7, 6, 5]);
    assert_eq!((b[at::STATUS], b[at::BYTES - 1]), (at::STATUS_OVERRANGE, 0));
    assert_eq!(Record::decode(&b), Some(r));
    assert_eq!(Record::decode(&b[..RECORD_BYTES - 1]), None);
}

/// A monitor whose bus died answers its last record for ever: past its age it is none, and so is one nobody measured.
/// Canaries `power-stale-accepted` and `power-synthetic-accepted`.
#[test]
fn stale_power_record_is_none() {
    use azos_abi::sensor_sample::SENSOR_SAMPLE_FLAG_SYNTHETIC;
    let r = Record { voltage_mv: 7_400, current_ma: 1_500, charge_mah: 9, epoch: 1, overrange: true };
    let s = azos_devif::powermon::sample(&r.encode(), 5_000);
    assert_eq!(Record::current(&s, 5_999, 1_000), Some(r), "over the range is said in the record");
    assert_eq!(Record::current(&s, 6_000, 1_000), None);
    assert_eq!(Record::current(&s, 4_999, 1_000), None, "another clock");
    assert_eq!(Record::current(&Sample { acq_ns: 0, ..s }, 10, 1_000), None, "of unknown time");
    assert_eq!(Record::current(&Sample { flags: s.flags | SENSOR_SAMPLE_FLAG_SYNTHETIC, ..s }, 5_999, 1_000), None);
    assert_eq!(Record::current(&Sample { len: 12, ..s }, 5_999, 1_000), None, "a record of another shape");
}

#[test]
fn the_wire_form_is_the_header_and_an_unconfigured_chip_is_not_ready() {
    let host = RefCell::new(Ring3Host(Ina219::new(CAL)));
    let lp = Loop { server: &host, sent: Cell::new(0), last: RefCell::new(MsgDesc::default()) };
    let mut c = PowerMonClient::new(&lp);
    assert_eq!(c.read().unwrap().code, outcome::NOT_READY, "no data, never a fabricated battery");
    let r = *lp.last.borrow();
    assert_eq!((r.n_words, r.n_caps), (1, 0));
    assert_eq!(r.words[0], header(POWERMON_ID, 1, PowerMonIdl::OP_READ));
    let st = c.stats().unwrap().value;
    assert!(!st.configured && st.samples == 0);
}

/// The kernel finds the endpoint by the name a topology grant gives it in the pool.
/// **Canary.** Change `ENDPOINT_NAME`: red.
#[test]
fn the_pool_name_is_the_topology_name_without_its_prefix() {
    assert_eq!(ENDPOINT.strip_prefix("endpoint."), Some(ENDPOINT_NAME));
    assert!(ENDPOINT_NAME.len() <= 24, "ENDPOINT_NAME_MAX");
}

/// Any other request is taken to act, so the kernel's call by name refuses it under containment.
/// **Canary.** Make `request_observes` answer `true` for any op of the interface: the unknown op is taken to read and the last two assertions fail.
#[test]
fn only_the_reading_ops_are_observing() {
    use azos_devif::powermon::{request_observes, OBSERVING_OPS};
    for o in PowerMonIdl::OPS.iter() {
        assert_eq!(request_observes(header(POWERMON_ID, 1, o.op)), OBSERVING_OPS.contains(&o.name), "{}", o.name);
        assert!(OBSERVING_OPS.contains(&o.name), "{} is a PowerMon op that acts: say so in the test", o.name);
    }
    let unknown = PowerMonIdl::OPS.iter().map(|o| o.op).max().unwrap() + 1;
    assert!(!request_observes(header(POWERMON_ID, 1, unknown)), "an op the interface does not declare was taken to read");
    assert!(!request_observes(header(POWERMON_ID ^ 1, 1, 1)), "another interface's op 1 was taken to read");
}

/// A channel's four words keep the sign of its bounds and of its scale.
#[test]
fn sensor_channel_round_trips() {
    use azos_devif::sensor::{raw_value, Channel};
    use azos_idl::{Reader, Wire, Writer};
    let c = Channel { quantity: 0xA5A5, width: 8, signed: true, rate_hz: u32::MAX, num: -3, den: i32::MAX, min: i64::MIN, max: -1 };
    let mut m = MsgDesc::default();
    let mut w = Writer::new(&mut m);
    c.put(&mut w);
    w.finish();
    assert_eq!(Channel::get(&mut Reader::new(&m)), c);
    assert_eq!(raw_value(&[0xFF, 0x7F], true), Some(0x7FFF));
    assert_eq!((raw_value(&[0xFF, 0xFF], true), raw_value(&[0xFF, 0xFF], false)), (Some(-1), Some(0xFFFF)));
    assert_eq!((raw_value(&[], false), raw_value(&[0; 9], false)), (None, None));
}
