// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A disable that meets another change of the shared PWM control register is never lost.

use crate::pwm_cfg::{SharedCfg, CFG_EN_ALWAYS, PWMCFG};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, PartialEq)]
enum When {
    BeforeStore,
    AfterStore,
}

type Act = Box<dyn FnOnce() + Send>;

/// The register, and what another CPU does once at a store to it.
struct Model {
    cfg: AtomicU32,
    act: Mutex<Option<(When, Act)>>,
}

impl Model {
    fn rd(&self, off: usize) -> u32 {
        assert_eq!(off, PWMCFG);
        self.cfg.load(Ordering::SeqCst)
    }

    fn wr(&self, off: usize, v: u32) {
        assert_eq!(off, PWMCFG);
        self.meet(When::BeforeStore);
        self.cfg.store(v, Ordering::SeqCst);
        self.meet(When::AfterStore);
    }

    fn meet(&self, now: When) {
        let mut act = self.act.lock().unwrap();
        if act.as_ref().is_some_and(|a| a.0 == now) {
            let (_, f) = act.take().unwrap();
            drop(act);
            f();
        }
    }

    fn enabled(&self) -> bool {
        self.rd(PWMCFG) & CFG_EN_ALWAYS != 0
    }
}

azos_drvkit::model32!(Model);

struct Pwm {
    reg: Model,
    cfg: SharedCfg,
}

impl Pwm {
    fn new(cfg: u32) -> Arc<Self> {
        Arc::new(Pwm { reg: Model { cfg: AtomicU32::new(cfg), act: Mutex::new(None) }, cfg: SharedCfg::new() })
    }

    fn enable(&self) {
        self.cfg.change(&self.reg, |c| c | CFG_EN_ALWAYS);
    }

    fn at(self: &Arc<Self>, when: When, f: impl FnOnce(Arc<Self>) + Send + 'static) {
        let me = self.clone();
        *self.reg.act.lock().unwrap() = Some((when, Box::new(move || f(me))));
    }
}

/// A disable comes between the read and the store of a change of the period, which read the enable: it waits, and the outputs end off.
///
/// **Mutant** `pwm-cfg-no-lock`: the period's store turns them on again.
#[test]
fn disable_waits_for_the_period() {
    let p = Pwm::new(CFG_EN_ALWAYS | 3);
    let other = Arc::new(Mutex::new(None));
    let put = other.clone();
    p.at(When::BeforeStore, move |p| {
        let t = std::thread::spawn(move || p.cfg.change(&p.reg, |c| c & !CFG_EN_ALWAYS));
        let mut spins = 0u64;
        while !t.is_finished() && spins < 200_000 {
            std::thread::yield_now();
            spins += 1;
        }
        *put.lock().unwrap() = Some(t);
    });
    p.cfg.change(&p.reg, |c| c & !0xF | 5);
    let t = other.lock().unwrap().take().expect("the disable never came");
    t.join().unwrap();
    assert_eq!(p.reg.rd(PWMCFG), 5, "the period stays and the outputs are off");
}

/// The panic's disable takes no lock and comes inside an enable, before its store; or the enable comes inside the disable, after its
/// store. The outputs end off, and an enable after both turns them on.
///
/// **Mutants** `pwm-cfg-stop-unseen`, and `pwm-cfg-stop-under-way-unseen` for the second.
#[test]
fn stop_inside_an_enable_stands() {
    let p = Pwm::new(3);
    p.at(When::BeforeStore, |p| p.cfg.stop(&p.reg));
    p.enable();
    assert!(!p.reg.enabled(), "the enable put its bit back over the stop");

    p.at(When::AfterStore, |p| p.enable());
    p.cfg.stop(&p.reg);
    assert!(!p.reg.enabled(), "an enable inside the stop stood");

    p.enable();
    assert_eq!(p.reg.rd(PWMCFG), CFG_EN_ALWAYS | 3);
}
