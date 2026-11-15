// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The real-time clock's host (`crates/core/devhost-api/src/rtc.rs`) under
//! both placements, over the goldfish RTC driver (`crates/drivers/rtc`) and
//! the kit's register file (`azos_drvkit::fake`).
//!
//! The kernel placement is the shared host behind one function pointer on the
//! caller's thread, the ring-3 placement an endpoint loop on its own thread
//! (`crate::KernelShaped`, `crate::Ring3Shaped`). The same requests must
//! give the same replies and the same register accesses under both.

use std::sync::{Arc, Mutex};
use std::thread::ThreadId;

use azos_devif::outcome;
use azos_devif::{IdlResult, MsgDesc, Out, RtcChipCall, RtcChipClient, Transport};
use azos_drvkit::fake::{Access, FakeMmio};
use azos_drvkit::{Mmio, Width};
use azos_rtc::goldfish::{Goldfish, TIME_HIGH, TIME_LOW};

use crate::rtc::RtcChipHost;
use crate::{Harness, KernelShaped, Ring3Shaped, TestLock, Timed, PLACE};

/// The chip's registers, shared by the host (which may sit on another thread)
/// and the test that reads what the driver wrote.
#[derive(Clone)]
struct Regs(Arc<Mutex<FakeMmio<0x20>>>);

impl Regs {
    fn new() -> Self {
        Regs(Arc::new(Mutex::new(FakeMmio::new())))
    }
    /// The time the chip holds, in nanoseconds.
    fn poke_ns(&self, ns: u64) {
        let r = self.0.lock().unwrap();
        r.poke32(TIME_LOW, ns as u32);
        r.poke32(TIME_HIGH, (ns >> 32) as u32);
    }
    fn ns(&self) -> u64 {
        let r = self.0.lock().unwrap();
        (r.peek32(TIME_HIGH) as u64) << 32 | r.peek32(TIME_LOW) as u64
    }
    fn take_log(&self) -> Vec<Access> {
        self.0.lock().unwrap().take_log()
    }
}

impl Mmio for Regs {
    fn load(&self, off: usize, w: Width) -> u64 {
        self.0.lock().unwrap().load(off, w)
    }
    fn store(&self, off: usize, w: Width, v: u64) {
        self.0.lock().unwrap().store(off, w, v)
    }
    fn base(&self) -> usize {
        0
    }
}

type Rtc = RtcChipHost<Goldfish<Regs>, TestLock<Goldfish<Regs>>>;

impl<R: azos_rtc::Rtc, L: crate::host::HostLock<R>> Timed for RtcChipHost<R, L> {
    fn elapse(&self, _: u32) {}
}

fn host(regs: &Regs) -> Rtc {
    RtcChipHost::new(TestLock(Mutex::new(Goldfish::new(regs.clone()))))
}

/// The generated client's transport into a harness.
struct Via<'a, X>(&'a X);

impl<X: Harness<Rtc>> Transport for &Via<'_, X> {
    fn call(&self, msg: &mut MsgDesc) -> IdlResult {
        let (rep, _): (MsgDesc, ThreadId) = self.0.call(msg);
        *msg = rep;
        Ok(())
    }
}

/// What a script saw: the replies, and the register accesses between them.
type Seen = Vec<(Result<u64, u32>, Vec<Access>)>;

fn answer<T>(r: IdlResult<Out<T>>, value: impl Fn(T) -> u64) -> Result<u64, u32> {
    match r {
        Ok(o) if o.is_ok() => Ok(value(o.value)),
        Ok(o) => Err(o.code),
        Err(_) => Err(u32::MAX),
    }
}

/// One run: `regs` holds `ns` nanoseconds; read it, set `set`, read it again.
fn script<X: Harness<Rtc>>(ns: u64, set: u64) -> (Seen, u64) {
    let regs = Regs::new();
    regs.poke_ns(ns);
    let (x, bound) = X::start(host(&regs), PLACE);
    assert_eq!(bound, Ok(()));
    let via = Via(&x);
    let mut client = RtcChipClient::new(&via);
    let mut seen: Seen = vec![];
    seen.push((answer(client.read(), |t| t), regs.take_log()));
    seen.push((answer(client.set(set), |()| 0), regs.take_log()));
    seen.push((answer(client.read(), |t| t), regs.take_log()));
    x.unbind();
    (seen, regs.ns())
}

fn both(ns: u64, set: u64) -> [(Seen, u64); 2] {
    [script::<KernelShaped<Rtc>>(ns, set), script::<Ring3Shaped>(ns, set)]
}

const NS: u64 = 1_000_000_000;
/// 2026-11-15T00:00:00Z.
const T0: u64 = 1_794_700_800;

fn read() -> Vec<Access> {
    vec![
        Access::Read { off: TIME_LOW, width: 4, val: (T0 * NS) & 0xffff_ffff },
        Access::Read { off: TIME_HIGH, width: 4, val: (T0 * NS) >> 32 },
    ]
}

/// **The same host reads the chip alike under both placements**: the same
/// reply and the same two register reads, low word first.
#[test]
fn both_placements_read_alike() {
    let [(kernel, _), (ring3, _)] = both(T0 * NS, T0 + 60);
    assert_eq!(kernel, ring3);
    assert_eq!(kernel[0], (Ok(T0), read()));
}

/// **The same host sets the chip alike under both placements**: the same
/// reply and the same two register writes, the high word first, and the chip
/// holds the time that was set.
#[test]
fn both_placements_set_alike() {
    let want = (T0 + 60) * NS;
    let [(kernel, kernel_ns), (ring3, ring3_ns)] = both(T0 * NS, T0 + 60);
    assert_eq!(kernel, ring3);
    assert_eq!((kernel_ns, ring3_ns), (want, want));
    assert_eq!(
        kernel[1],
        (
            Ok(0),
            vec![
                Access::Write { off: TIME_HIGH, width: 4, val: want >> 32 },
                Access::Write { off: TIME_LOW, width: 4, val: want & 0xffff_ffff },
            ]
        )
    );
}

/// **A chip with no time is refused under both placements**: a goldfish
/// count of zero is a device nobody gave a host clock, and it travels as
/// `NOT_READY`, never as a time. **Canary** `rtc-lost-as-zero-canary`: the
/// host serves it as the epoch.
#[test]
fn a_lost_time_is_refused() {
    for (seen, _) in both(0, T0) {
        assert_eq!(seen[0].0, Err(outcome::NOT_READY));
    }
}

/// **A time the chip cannot hold is refused before a register is written**,
/// under both placements.
#[test]
fn a_time_past_range_fails() {
    for (seen, ns) in both(T0 * NS, u64::MAX) {
        assert_eq!(seen[1], (Err(outcome::BAD_ARGUMENT), vec![]));
        assert_eq!(ns, T0 * NS, "the chip kept its time");
    }
}

/// **The lifecycle touches no register**: `bind`, `quiesce`, `reset` and
/// `unbind` leave the chip's window as the host found it (the alarm and
/// interrupt registers are not the host's), and a row that says `stateless`
/// binds.
#[test]
fn lifecycle_touches_no_register() {
    use crate::host::DeviceHost;
    let regs = Regs::new();
    let h = host(&regs);
    assert_eq!(h.bind(None, &PLACE), Ok(()));
    assert_eq!((h.quiesce(), h.reset()), (Ok(()), Ok(())));
    h.unbind();
    assert_eq!(regs.take_log(), vec![]);
}
