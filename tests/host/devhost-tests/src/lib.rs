// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Contract tests of `DeviceHost` for the buzzer, under both hosts a row can use.
//! The buzzer sources are included by `#[path]`.
//! [`KernelShaped`] serves a call on the caller's thread, through one function pointer, from several threads at once.
//! That is how the kernel serves a call: on the caller's stack, from any CPU.
//! [`Ring3Shaped`] lives on its own thread and serves one message at a time, as a ring-3 driver's endpoint loop.
//! The same requests must yield the same replies and the same channel writes under both.
//! `bind`, `serve`, `quiesce`, `reset`, and `unbind` must hold under both.
//! Both harnesses are generic over the host; nothing is `dyn`.



/// What a hosted operation knows of its caller. The fields match the kernel's.
/// The kernel type's methods ask the capability store. The buzzer reads none of them.
pub mod caller {
    #[derive(Clone, Copy, Debug)]
    pub struct Caller {
        pub tid: u32,
        pub badge: u32,
        pub rights: azos_abi::cap::CapPerms,
        pub ep: u32,
    }

    impl crate::host::Who for Caller {
        fn badge(&self) -> u32 {
            self.badge
        }
    }
}

#[path = "../../../../crates/core/devhost-api/src/host.rs"]
pub mod host;
#[path = "../../../../crates/core/devhost-api/src/buzzer.rs"]
pub mod buzzer;
#[path = "../../../../crates/core/devhost-api/src/rtc.rs"]
pub mod rtc;

#[cfg(test)]
mod rtc_tests;

use std::sync::mpsc::{channel, Sender};
use std::thread::{self, JoinHandle, ThreadId};

use azos_abi::cap::CapPerms;
use azos_safety_list::{Host, PlaceSpec};

use buzzer::{BuzzerHost, Played};
use caller::Caller;
use host::{DeviceHost, HostError, HostLock};

use azos_buzzer::Pwm;
use azos_devif::MsgDesc;

/// The host clock: both harnesses advance the sound the same way.
pub trait Timed {
    fn elapse(&self, ms: u32);
}

/// What a ring-3 host is told of its caller: the badge its message came with.
pub struct Badge(pub u32);

impl host::Who for Badge {
    fn badge(&self) -> u32 {
        self.0
    }
}

/// A host's state behind a lock of the test's own.
/// Each harness shares or owns the host, and the host keeps its exclusion.
pub struct TestLock<T>(pub std::sync::Mutex<T>);

impl<T: Send> HostLock<T> for TestLock<T> {
    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        f(&mut self.0.lock().unwrap())
    }
}

impl<P: Pwm, L: HostLock<Played<P>>> Timed for BuzzerHost<P, L> {
    fn elapse(&self, ms: u32) {
        self.with(|b| b.drv.elapse(ms))
    }
}

/// The buzzer row both harnesses bind. `stateless` is set so the row can move.
pub const PLACE: PlaceSpec = PlaceSpec { host: Host::Kernel, stateless: true, call_budget_us: 0 };

/// The caller a request comes from (an endpoint capability that may act).
pub const WHO: Caller = Caller { tid: 7, badge: 0, rights: CapPerms::RW, ep: 3 };

/// What a test asks of a host, whichever shape it has.
pub trait Harness<H>: Sized {
    /// Take `host` and bind it for `place`.
    fn start(host: H, place: PlaceSpec) -> (Self, Result<(), HostError>);
    /// One request, answered; the thread it was served on.
    fn call(&self, req: &MsgDesc) -> (MsgDesc, ThreadId);
    /// Some time passed on the host's clock.
    fn elapse(&self, ms: u32);
    fn quiesce(&self) -> Result<(), HostError>;
    fn reset(&self) -> Result<(), HostError>;
    fn unbind(self);
}

/// The kernel's shape: one `fn` pointer per hosted interface, built from `serve` and called on the caller's thread.
/// The host is shared, so several callers may be in it at once.
pub struct KernelShaped<H: 'static> {
    host: &'static H,
    dispatch: fn(&H, &Caller, &MsgDesc, &mut MsgDesc),
}

impl<H: DeviceHost + Timed + 'static> Harness<H> for KernelShaped<H> {
    fn start(host: H, place: PlaceSpec) -> (Self, Result<(), HostError>) {
        let host: &'static H = Box::leak(Box::new(host));
        let bound = host.bind(None, &place);
        (KernelShaped { host, dispatch: |h, who, req, rep| h.serve(who, req, rep) }, bound)
    }
    fn call(&self, req: &MsgDesc) -> (MsgDesc, ThreadId) {
        let mut rep = MsgDesc::default();
        (self.dispatch)(self.host, &WHO, req, &mut rep);
        (rep, thread::current().id())
    }
    fn elapse(&self, ms: u32) {
        self.host.elapse(ms)
    }
    fn quiesce(&self) -> Result<(), HostError> {
        self.host.quiesce()
    }
    fn reset(&self) -> Result<(), HostError> {
        self.host.reset()
    }
    fn unbind(self) {
        self.host.unbind()
    }
}

/// What reaches the ring-3 host's one port.
enum Msg {
    Call(MsgDesc, Sender<(MsgDesc, ThreadId)>),
    Elapse(u32, Sender<()>),
    Quiesce(Sender<Result<(), HostError>>),
    Reset(Sender<Result<(), HostError>>),
    Unbind(Sender<()>),
}

/// The ring-3 shape: the host lives on its own thread and serves one message at a time from its port.
/// The caller is the badge the message carries.
/// The entry compiles only when the host's driver is not one a safety decision reads. The buzzer's is not.
///
/// ```
/// const DRIVER: &str = azos_safety_list::BUZZER.driver;
/// # use azos_devhost_tests::{host::{DeviceHost, HostError, Who}, Harness, Ring3Shaped, Timed, PLACE};
/// # use azos_devif::MsgDesc;
/// # use azos_hwbus::Device;
/// # use azos_safety_list::PlaceSpec;
/// struct Host;
/// impl DeviceHost for Host {
///     const KEY: u16 = 0;
///     const STATELESS: bool = true;
///     const DRIVER: &'static str = DRIVER;
///     fn bind(&self, _: Option<&Device>, _: &PlaceSpec) -> Result<(), HostError> { Ok(()) }
///     fn quiesce(&self) -> Result<(), HostError> { Ok(()) }
///     fn reset(&self) -> Result<(), HostError> { Ok(()) }
///     fn unbind(&self) {}
///     fn serve<W: Who>(&self, _: &W, _: &MsgDesc, _: &mut MsgDesc) {}
/// }
/// impl Timed for Host {
///     fn elapse(&self, _: u32) {}
/// }
/// let (x, bound) = <Ring3Shaped as Harness<Host>>::start(Host, PLACE);
/// assert_eq!(bound, Ok(()));
/// <Ring3Shaped as Harness<Host>>::unbind(x);
/// ```
///
/// The watchdog is a driver a safety decision reads, so the same host under that name does not build.
///
/// ```compile_fail,E0080
/// const DRIVER: &str = "WDT";
/// # use azos_devhost_tests::{host::{DeviceHost, HostError, Who}, Harness, Ring3Shaped, Timed, PLACE};
/// # use azos_devif::MsgDesc;
/// # use azos_hwbus::Device;
/// # use azos_safety_list::PlaceSpec;
/// struct Host;
/// impl DeviceHost for Host {
///     const KEY: u16 = 0;
///     const STATELESS: bool = true;
///     const DRIVER: &'static str = DRIVER;
///     fn bind(&self, _: Option<&Device>, _: &PlaceSpec) -> Result<(), HostError> { Ok(()) }
///     fn quiesce(&self) -> Result<(), HostError> { Ok(()) }
///     fn reset(&self) -> Result<(), HostError> { Ok(()) }
///     fn unbind(&self) {}
///     fn serve<W: Who>(&self, _: &W, _: &MsgDesc, _: &mut MsgDesc) {}
/// }
/// impl Timed for Host {
///     fn elapse(&self, _: u32) {}
/// }
/// let (x, bound) = <Ring3Shaped as Harness<Host>>::start(Host, PLACE);
/// assert_eq!(bound, Ok(()));
/// <Ring3Shaped as Harness<Host>>::unbind(x);
/// ```
pub struct Ring3Shaped {
    port: Sender<Msg>,
    thread: JoinHandle<()>,
}

impl<H: DeviceHost + Timed + Send + 'static> Harness<H> for Ring3Shaped {
    fn start(host: H, place: PlaceSpec) -> (Self, Result<(), HostError>) {
        const { assert!(!azos_safety_list::safety_read(H::DRIVER), "a driver a safety decision reads has no ring-3 host") };
        let (port, rx) = channel::<Msg>();
        let (bound_tx, bound_rx) = channel();
        let thread = thread::spawn(move || {
            bound_tx.send(host.bind(None, &place)).unwrap();
            while let Ok(m) = rx.recv() {
                match m {
                    Msg::Call(req, back) => {
                        let mut rep = MsgDesc::default();
                        host.serve(&Badge(req.badge as u32), &req, &mut rep);
                        back.send((rep, thread::current().id())).unwrap();
                    }
                    Msg::Elapse(ms, back) => {
                        host.elapse(ms);
                        back.send(()).unwrap();
                    }
                    Msg::Quiesce(back) => back.send(host.quiesce()).unwrap(),
                    Msg::Reset(back) => back.send(host.reset()).unwrap(),
                    Msg::Unbind(back) => {
                        host.unbind();
                        back.send(()).unwrap();
                        return;
                    }
                }
            }
        });
        let bound = bound_rx.recv().unwrap();
        (Ring3Shaped { port, thread }, bound)
    }
    fn call(&self, req: &MsgDesc) -> (MsgDesc, ThreadId) {
        let (tx, rx) = channel();
        self.port.send(Msg::Call(*req, tx)).unwrap();
        rx.recv().unwrap()
    }
    fn elapse(&self, ms: u32) {
        let (tx, rx) = channel();
        self.port.send(Msg::Elapse(ms, tx)).unwrap();
        rx.recv().unwrap()
    }
    fn quiesce(&self) -> Result<(), HostError> {
        let (tx, rx) = channel();
        self.port.send(Msg::Quiesce(tx)).unwrap();
        rx.recv().unwrap()
    }
    fn reset(&self) -> Result<(), HostError> {
        let (tx, rx) = channel();
        self.port.send(Msg::Reset(tx)).unwrap();
        rx.recv().unwrap()
    }
    fn unbind(self) {
        let (tx, rx) = channel();
        self.port.send(Msg::Unbind(tx)).unwrap();
        rx.recv().unwrap();
        self.thread.join().unwrap();
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use azos_buzzer::{TONE_ALERT, TONE_OK};
    use azos_devif::{BuzzerCall, BuzzerClient, Transport};

    /// One write the chip logic made to its channel.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Write {
        Period(u32),
        Duty(u32),
        On,
        Off,
    }

    /// A channel that records what it was told and may refuse everything.
    #[derive(Clone, Default)]
    struct FakePwm {
        log: Arc<Mutex<Vec<Write>>>,
        refuse: Arc<Mutex<bool>>,
    }

    impl FakePwm {
        fn put(&self, w: Write) -> bool {
            self.log.lock().unwrap().push(w);
            !*self.refuse.lock().unwrap()
        }
        fn take(&self) -> Vec<Write> {
            core::mem::take(&mut *self.log.lock().unwrap())
        }
    }

    impl Pwm for FakePwm {
        fn set_period_ns(&mut self, period_ns: u32) -> bool {
            self.put(Write::Period(period_ns))
        }
        fn set_duty_pct(&mut self, pct: u32) -> bool {
            self.put(Write::Duty(pct))
        }
        fn enable(&mut self) -> bool {
            self.put(Write::On)
        }
        fn disable(&mut self) -> bool {
            self.put(Write::Off)
        }
    }

    type Buzz = BuzzerHost<FakePwm, TestLock<Played<FakePwm>>>;

    /// The generated client's transport into a harness, recording the thread that served the last call.
    struct Via<'a, X> {
        x: &'a X,
        on: Mutex<Option<ThreadId>>,
    }

    impl<'a, X: Harness<Buzz>> Via<'a, X> {
        fn new(x: &'a X) -> Self {
            Via { x, on: Mutex::new(None) }
        }
        fn served_on(&self) -> ThreadId {
            self.on.lock().unwrap().unwrap()
        }
    }

    impl<X: Harness<Buzz>> Transport for &Via<'_, X> {
        fn call(&self, msg: &mut MsgDesc) -> azos_devif::IdlResult {
            let (rep, on) = self.x.call(msg);
            *msg = rep;
            *self.on.lock().unwrap() = Some(on);
            Ok(())
        }
    }

    fn host() -> (Buzz, FakePwm) {
        let pwm = FakePwm::default();
        (BuzzerHost::new(TestLock(Mutex::new(Played::new(pwm.clone())))), pwm)
    }

    /// A tone of `freq` Hz, as the chip logic starts it.
    fn tone(freq: u16) -> Vec<Write> {
        vec![Write::Period(1_000_000_000 / freq as u32), Write::Duty(azos_buzzer::DUTY_PCT), Write::On]
    }

    /// One step of the script: its name, what it answered, what reached the channel.
    type Seen = (&'static str, Vec<u32>, Vec<Write>);

    /// The script both harnesses run.
    fn script<X: Harness<Buzz>>() -> Vec<Seen> {
        let (h, pwm) = host();
        let (x, bound) = X::start(h, PLACE);
        let mut seen = vec![("bind", vec![bound.is_ok() as u32], pwm.take())];
        let via = Via::new(&x);
        let mut client = BuzzerClient::new(&via);
        let code = |r: azos_devif::IdlResult<azos_devif::Out<()>>| r.map_or(u32::MAX, |o| o.code);
        seen.push(("beep", vec![code(client.beep())], pwm.take()));
        seen.push(("tone", vec![code(client.tone(440, 30))], pwm.take()));
        x.elapse(30);
        seen.push(("tone ends", vec![], pwm.take()));
        seen.push(("alert", vec![code(client.alert())], pwm.take()));
        x.elapse(80);
        seen.push(("alert gap", vec![], pwm.take()));
        seen.push(("quiesce", vec![x.quiesce().is_ok() as u32], pwm.take()));
        x.elapse(1_000);
        seen.push(("after quiesce", vec![], pwm.take()));
        seen.push(("reset", vec![x.reset().is_ok() as u32], pwm.take()));
        x.unbind();
        seen.push(("unbind", vec![], pwm.take()));
        seen
    }

    fn both() -> [Vec<Seen>; 2] {
        [script::<KernelShaped<Buzz>>(), script::<Ring3Shaped>()]
    }

    fn step<'a>(seen: &'a [Seen], name: &str) -> &'a Seen {
        seen.iter().find(|s| s.0 == name).unwrap()
    }

    /// The same implementation answers and drives the device alike under both hosts.
    /// Every reply and every write of the script match, and the script did play.
    #[test]
    fn both_harnesses_answer_and_drive_the_channel_alike() {
        let [kernel, ring3] = both();
        assert_eq!(kernel, ring3);
        assert_eq!(step(&kernel, "beep").1, vec![azos_devif::outcome::OK]);
        assert_eq!(step(&kernel, "beep").2, tone(TONE_OK));
        assert_eq!(step(&kernel, "tone ends").2, vec![Write::Off]);
        assert_eq!(step(&kernel, "alert").2, tone(TONE_ALERT));
        assert_eq!(step(&kernel, "alert gap").2, vec![Write::Off]);
    }

    /// `bind` leaves the device silent before the first request, under both hosts.
    #[test]
    fn bind_silences_the_channel_under_both_harnesses() {
        for seen in both() {
            assert_eq!(seen[0], ("bind", vec![1], vec![Write::Off]));
        }
    }

    /// After `quiesce`, nothing the host started reaches the device.
    /// The alert was mid-pattern, and its remaining steps never play.
    /// Canary `quiesce-keeps-sound-canary`: the pattern goes on.
    #[test]
    fn quiesce_drops_the_pending_steps_under_both_harnesses() {
        for seen in both() {
            assert_eq!(step(&seen, "quiesce"), &("quiesce", vec![1], vec![]));
            assert_eq!(step(&seen, "after quiesce").2, vec![]);
        }
    }

    /// Mutant: `devhost-resume-answered`.
    #[test]
    fn a_resume_is_refused() {
        let (h, pwm) = host();
        assert!(h.bind(None, &PLACE).is_ok() && h.quiesce().is_ok());
        pwm.take();
        assert_eq!((h.resume(), pwm.take()), (Err(HostError::NotBound), vec![]));
    }

    /// `reset` takes the device to its power-on state (silent), and `unbind` issues nothing.
    #[test]
    fn reset_silences_and_unbind_issues_nothing() {
        for seen in both() {
            assert_eq!(step(&seen, "reset"), &("reset", vec![1], vec![Write::Off]));
            assert_eq!(step(&seen, "unbind").2, vec![]);
        }
    }

    /// The kernel shape serves on the caller's thread, and the ring-3 shape serves on its own.
    /// The agreement above is between two different hosts.
    #[test]
    fn the_kernel_shape_serves_on_the_callers_thread_and_ring3_on_its_own() {
        let me = thread::current().id();
        let (k, _) = <KernelShaped<Buzz> as Harness<Buzz>>::start(host().0, PLACE);
        let via = Via::new(&k);
        BuzzerClient::new(&via).off().unwrap();
        assert_eq!(via.served_on(), me);
        let (r, _) = <Ring3Shaped as Harness<Buzz>>::start(host().0, PLACE);
        let via = Via::new(&r);
        BuzzerClient::new(&via).off().unwrap();
        assert_ne!(via.served_on(), me);
        <Ring3Shaped as Harness<Buzz>>::unbind(r);
    }

    /// The kernel host is shared, so callers on several threads at once are each served whole.
    /// `&self` and the host's own lock keep each call whole, and every request answers.
    #[test]
    fn the_kernel_shape_serves_callers_on_several_threads_at_once() {
        const CALLERS: usize = 4;
        const CALLS_PER_THREAD: usize = 200;
        let (h, pwm) = host();
        let (k, bound) = <KernelShaped<Buzz> as Harness<Buzz>>::start(h, PLACE);
        bound.unwrap();
        pwm.take();
        let k = &k;
        thread::scope(|s| {
            for _ in 0..CALLERS {
                s.spawn(move || {
                    let via = Via::new(k);
                    for _ in 0..CALLS_PER_THREAD {
                        assert!(BuzzerClient::new(&via).beep().unwrap().is_ok());
                    }
                });
            }
        });
        assert_eq!(pwm.take(), tone(TONE_OK).repeat(CALLERS * CALLS_PER_THREAD));
    }

    /// A stateless row moves with nothing carried across.
    /// Quiesce, reset, and unbind a host mid-sound, then bind a fresh host of the same driver under the other shape.
    /// It starts silent and plays only what it is asked.
    #[test]
    fn a_move_between_the_shapes_carries_no_state() {
        let (h, pwm) = host();
        let (k, _) = <KernelShaped<Buzz> as Harness<Buzz>>::start(h, PLACE);
        BuzzerClient::new(&Via::new(&k)).on(1000).unwrap();
        <KernelShaped<Buzz> as Harness<Buzz>>::quiesce(&k).unwrap();
        <KernelShaped<Buzz> as Harness<Buzz>>::reset(&k).unwrap();
        <KernelShaped<Buzz> as Harness<Buzz>>::unbind(k);
        pwm.take();
        let (r, bound) = <Ring3Shaped as Harness<Buzz>>::start(BuzzerHost::new(TestLock(Mutex::new(Played::new(pwm.clone())))), PLACE);
        assert_eq!(bound, Ok(()));
        assert_eq!(pwm.take(), vec![Write::Off]);
        <Ring3Shaped as Harness<Buzz>>::elapse(&r, 10_000);
        assert_eq!(pwm.take(), vec![]);
        <Ring3Shaped as Harness<Buzz>>::unbind(r);
    }

    /// A refusing device fails the step under both hosts.
    /// `bind` and `reset` answer `Device`, and an op answers `FAULT`.
    #[test]
    fn a_refused_write_fails_the_step_under_both_harnesses() {
        fn run<X: Harness<Buzz>>() -> (Result<(), HostError>, u32, Result<(), HostError>) {
            let (h, pwm) = host();
            *pwm.refuse.lock().unwrap() = true;
            let (x, bound) = X::start(h, PLACE);
            let beep = BuzzerClient::new(&Via::new(&x)).beep().unwrap().code;
            let reset = x.reset();
            x.unbind();
            (bound, beep, reset)
        }
        let want = (Err(HostError::Device), azos_devif::outcome::FAULT, Err(HostError::Device));
        assert_eq!(run::<KernelShaped<Buzz>>(), want);
        assert_eq!(run::<Ring3Shaped>(), want);
    }

    /// The buzzer's constants are the contract's: no kernel-table row, since it is a task-hosted endpoint.
    /// It is stateless, which is what lets its row move.
    #[test]
    fn the_buzzer_is_a_stateless_task_hosted_interface() {
        assert_eq!(<Buzz as DeviceHost>::KEY, 0);
        const { assert!(<Buzz as DeviceHost>::STATELESS) };
        const { assert!(!<Buzz as DeviceHost>::SAFETY_READ) };
        let fixed = PlaceSpec { stateless: false, ..PLACE };
        let (r, bound) = <Ring3Shaped as Harness<Buzz>>::start(host().0, fixed);
        assert_eq!(bound, Ok(()), "a row that does not move may hold a stateless host");
        <Ring3Shaped as Harness<Buzz>>::unbind(r);
    }
}
