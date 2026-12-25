// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `uas-answer-drop` in a process of its own: an armed point is global.

use azos_chaos::Point;
use azos_usb::class::msc::{Fail, Msc, State};
use azos_usb::class::{Registry, UsbClassDirect};
use azos_usb::hw::Clock;
use azos_usb_tests::devices::uas_drive;
use azos_usb_tests::harness::Rig;
use azos_usb_tests::mock::{MockClock, MockMem};

/// The drive answers its first command, the answer is thrown away, and Bulk-Only takes over once the command timed out.
#[test]
fn lost_answer_times_the_command_out() {
    let mut rig = Rig::new();
    let mut msc: UsbClassDirect<Msc<'static, MockMem, MockClock>> = UsbClassDirect(Msc::new(rig.hw.mem(), rig.hw.clock(), &rig.rings[..]));
    msc.0.allow_attached(true);
    let dev = uas_drive(true, 4);
    rig.hw.attach_root(1, dev.clone());
    azos_chaos::arm_times(Point::UasAnswerDrop, 1, 0, 1);
    for _ in 0..azos_limits::USB_MSC_TIMEOUT_MS as u32 + 3_000 {
        let mut reg = Registry::new();
        reg.register(0, Msc::<MockMem, MockClock>::rule(), &mut msc).unwrap();
        rig.usb.service(&mut reg);
        drop(reg);
        if let Some(c) = msc.0.session_wanted() {
            let mut s = rig.usb.session(c);
            msc.0.open(&mut s);
        }
        msc.0.service();
        // The status of whatever command came: good, and no data.
        let sent: Vec<_> = std::mem::take(&mut dev.borrow_mut().out_log).into_iter().filter(|(ep, _)| *ep == 4).collect();
        for (_, iu) in sent {
            rig.hw.inject_stream(&dev, 3, u16::from_be_bytes([iu[2], iu[3]]), &[3, 0, iu[2], iu[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        }
        rig.hw.clock().delay_us(1_000);
        if msc.0.left_uas().is_some() {
            break;
        }
    }
    assert_eq!(azos_chaos::fired(Point::UasAnswerDrop), 1);
    assert_eq!((msc.0.state(), msc.0.left_uas()), (State::Probing, Some(Fail::Timeout)));
}
