// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! USB Attached SCSI (protocol 0x62) on a SuperSpeed bus: a command pipe, a status pipe and a data pipe each way, all but the first with streams. A command's tag is its stream: its lane, counted from 1.
//! A command failed by its answer may leave its data transfer queued; [`UsbDevice::stream_cancel`] ends that one alone.
//! A transport fault ends all this for the device. Bulk-Only takes over where the device has it, and what was held runs again there. Many bridges work only that way.

use azos_scsi::uas::{command_iu, parse_answer, Answer, BUSY as SCSI_BUSY, CHECK_CONDITION, COMMAND_IU_LEN, GOOD, TASK_SET_FULL};

use super::*;
use crate::xhci::trb::cc;

/// Where a lane's answer lands, in its first page.
const IU_OFF: usize = 256;
const IU_LEN: usize = 128;
/// Settings of an interface that are looked at.
const MAX_ALT: u32 = 3;

/// The device has no room for another command now. As NOT READY, OPERATION IN PROGRESS: tried again for as long as a unit that is becoming ready.
const NO_ROOM: Sense = Sense { key: 0x02, asc: 0x04, ascq: 0x07 };
/// Any other status without sense data: ABORTED COMMAND, tried once more.
const ENDED: Sense = Sense { key: 0x0B, asc: 0, ascq: 0 };

pub(super) struct Pipes<'q> {
    pub command: PipeEnd<'q>,
    pub status: PipeEnd<'q>,
}

/// The transfers of one command, by the code of their tags ([`Phase::code`] has the lower ones).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Part {
    Command = 11,
    Answer = 12,
    Data = 13,
}

impl Part {
    const fn bit(self) -> u8 {
        1 << (self as u8 - Part::Command as u8)
    }
}

struct Setting {
    /// In the interface's table, and as SET_INTERFACE names it.
    alt: u32,
    value: u8,
    /// Command, status, data in, data out.
    eps: [u8; 4],
    streams: u32,
}

/// The first setting whose Pipe Usage descriptors name the four pipes, with streams where they are needed.
fn survey(dev: &mut dyn UsbDevice) -> Option<Setting> {
    (0..=MAX_ALT).find_map(|alt| {
        let (mut eps, mut streams) = ([0u8; 4], u32::MAX);
        for n in 0..=0xff {
            let e = dev.endpoint(alt << 8 | n);
            if e.code != OK {
                break;
            }
            let usage = (e.value >> 56) as usize;
            if (1..=4).contains(&usage) {
                eps[usage - 1] = e.value as u8;
                if usage != 1 {
                    let exponent = (e.value >> 48) as u8;
                    streams = streams.min(if exponent == 0 { 0 } else { 1 << exponent.min(16) });
                }
            }
        }
        let way = |ep: u8, dir_in: bool| ep & 0x0f != 0 && (ep & 0x80 != 0) == dir_in;
        let whole = way(eps[0], false) && way(eps[1], true) && way(eps[2], true) && way(eps[3], false) && streams != 0;
        whole.then(|| Setting { alt, value: if alt == 0 { dev.info(6).value as u8 } else { alt as u8 }, eps, streams })
    })
}

impl<'q, M: Memory, C: Clock> Msc<'q, M, C> {
    /// Answers for a command that was not theirs.
    pub fn stray_answers(&self) -> u32 {
        self.stray_answers
    }

    /// Open the USB Attached SCSI setting, with as many streams as the device, the controller and [`LANES`] have. Nothing stays open on `Err`.
    pub(super) fn open_attached(&mut self, dev: &mut dyn UsbDevice) -> Result<(), Fail> {
        // The administrator knows this bridge.
        let bulk_only = dev.info(10);
        if !self.attached_allowed || bulk_only.code == OK && bulk_only.value & 1 != 0 {
            return Err(Fail::NoEndpoints);
        }
        let s = survey(dev).ok_or(Fail::NoEndpoints)?;
        let [command, status, data_in, data_out] = s.eps;
        let pipe = |ep: u8, streams: u32| ep as u32 | s.alt << 8 | streams << 16;
        let mut n = s.streams.min(LANES as u32);
        let status = loop {
            match open_as(dev, self.rings, pipe(status, n)) {
                Ok(e) => break e,
                Err(f) if n <= 1 => return Err(f),
                Err(_) => n /= 2,
            }
        };
        let rest = [pipe(data_in, n), pipe(data_out, n), pipe(command, 0), 0].map(|ep| open_as(dev, self.rings, ep).ok());
        match rest {
            [Some(bin), Some(bout), Some(command), Some(ctl)] => {
                self.pipes = Some(super::Pipes { ctl, bin, bout, ep_in: data_in, ep_out: data_out, uas: Some(Pipes { command, status }) });
                self.setting = s.value;
                self.queue = self.give_buffers(n as usize);
                Ok(())
            }
            ends => {
                [Some(status)].into_iter().chain(ends).flatten().for_each(|e| give_back(dev, e));
                Err(Fail::Pipe)
            }
        }
    }

    /// A buffer for each of the first `n` lanes, or for as many as there is memory for. Lane 0 has its own.
    fn give_buffers(&mut self, n: usize) -> u8 {
        for l in 1..n {
            let Some(b) = self.mem.alloc_region(PAGE + STAGE_BYTES, PAGE, self.mask) else { return l as u8 };
            self.lanes[l].buf = Some(b);
        }
        n as u8
    }

    /// Queue the lane's command: where its answer and its data go, then the command itself.
    pub(super) fn submit_attached(&mut self, l: usize) {
        let lane = &mut self.lanes[l];
        let lun = lane.lun;
        let (Some(run), Some(buf), Some(p)) = (lane.run.as_mut(), lane.buf.as_ref(), self.pipes.as_mut()) else { return };
        let Some(u) = p.uas.as_mut() else { return };
        let stream = l as u16 + 1;
        let tag = |part: Part| run.tag << 4 | part as u32;
        buf.write_bytes(CBW_OFF, &command_iu(stream, lun, &run.cdb));
        self.mem.to_device(buf.cpu().wrapping_add(CBW_OFF), COMMAND_IU_LEN);
        let answer = xfer(tag(Part::Answer), Dir::In, buf.bus_at(IU_OFF), IU_LEN as u32).on_stream(stream);
        let command = xfer(tag(Part::Command), Dir::Out, buf.bus_at(CBW_OFF), COMMAND_IU_LEN as u32);
        let data = match run.data {
            Data::None => None,
            Data::In { off, len } => Some((&mut p.bin, xfer(tag(Part::Data), Dir::In, buf.bus_at(off), len))),
            Data::Out { off, len } => {
                self.mem.to_device(buf.cpu().wrapping_add(off), len as usize);
                Some((&mut p.bout, xfer(tag(Part::Data), Dir::Out, buf.bus_at(off), len)))
            }
        };
        run.waits = Part::Command.bit() | Part::Answer.bit() | if data.is_some() { Part::Data.bit() } else { 0 };
        let mut queued = matches!(u.status.sq.push(answer), Push::Pushed);
        if let Some((pipe, t)) = data {
            queued &= matches!(pipe.sq.push(t.on_stream(stream)), Push::Pushed);
        }
        queued &= matches!(u.command.sq.push(command), Push::Pushed);
        self.submitted = true;
        if !queued {
            // A pipe never holds more than one transfer of each lane, so a full ring is broken.
            self.fail(Fail::Transport);
        }
    }

    /// The next completion of a tagged command. The answer comes last, so that what it ends is known.
    pub(super) fn pop_attached(&mut self) -> Option<(Part, Completion)> {
        let p = self.pipes.as_mut()?;
        let u = p.uas.as_mut()?;
        let pipes = [(Part::Command, &mut u.command), (Part::Data, &mut p.bin), (Part::Data, &mut p.bout), (Part::Answer, &mut u.status)];
        pipes.into_iter().find_map(|(part, e)| Some((part, e.cq.pop()?)))
    }

    pub(super) fn attached_done(&mut self, part: Part, c: Completion) {
        let waits = |r: Run| r.waits & part.bit() != 0 && Self::wire_tag(&r, part as u32) == c.tag;
        let Some((l, mut run)) = self.lanes.iter().enumerate().find_map(|(l, n)| Some((l, n.run.filter(|r| waits(*r))?))) else { return };
        run.waits &= !part.bit();
        match (part, c.status) {
            (Part::Command, Status::Ok) if c.actual as usize == COMMAND_IU_LEN => {}
            (Part::Data, Status::Ok) => {
                run.actual = c.actual;
                if let (Data::In { off, len }, Some(buf)) = (run.data, self.lanes[l].buf.as_ref()) {
                    self.mem.from_device(buf.cpu().wrapping_add(off), c.actual.min(len) as usize);
                }
            }
            // Ended by `end_data`.
            (Part::Data, Status::Other(cc::STOPPED)) if run.answer.is_some() => {}
            // CHAOS `uas-answer-drop`: this command times out.
            (Part::Answer, Status::Ok) if azos_chaos::fire(azos_chaos::Point::UasAnswerDrop) => return,
            (Part::Answer, Status::Ok) => match self.answer(l, c.actual as usize) {
                // The device names a command of its choice: neither that one nor this one ends by it. This one times out.
                Some(a) if a.tag() as usize != l + 1 => {
                    self.stray_answers = self.stray_answers.saturating_add(1);
                    return;
                }
                Some(Answer::Status { status, sense, .. }) => {
                    run.answer = Some(if status == GOOD { Outcome::Good } else { Outcome::CheckCondition });
                    self.lanes[l].sense = match status {
                        GOOD => None,
                        CHECK_CONDITION => sense,
                        SCSI_BUSY | TASK_SET_FULL => Some(NO_ROOM),
                        _ => Some(ENDED),
                    };
                }
                _ => return self.transport_error(l, Fail::Transport),
            },
            _ => return self.transport_error(l, Fail::Transport),
        }
        self.lanes[l].run = Some(run);
        let Some(out) = run.answer else { return };
        if run.waits == 0 {
            self.lanes[l].run = None;
            self.cancel &= !(1 << l);
            let short = out == Outcome::Good && run.actual != run.data.len();
            return self.after(l, run.step, run.actual, if short { Outcome::Short } else { out });
        }
        if out == Outcome::CheckCondition && run.waits == Part::Data.bit() {
            self.cancel |= 1 << l;
            self.submitted = true;
        }
    }

    fn answer(&self, l: usize, len: usize) -> Option<Answer> {
        let buf = self.lanes[l].buf.as_ref()?;
        let mut iu = [0u8; IU_LEN];
        let iu = &mut iu[..len.min(IU_LEN)];
        self.mem.from_device(buf.cpu().wrapping_add(IU_OFF), IU_LEN);
        buf.read_bytes(IU_OFF, iu);
        parse_answer(iu)
    }

    /// The unit looked at is done with. After the last one, the device is what was found.
    pub(super) fn next_attached(&mut self) {
        (self.ident, self.started) = (None, false);
        self.next_try_us = self.clock.now_us();
        self.looked += 1;
        if self.looked < self.nluns {
            self.lun = self.luns[self.looked as usize];
            return;
        }
        self.nluns = 0;
        for (i, u) in self.units.iter_mut().enumerate() {
            if self.seen & 1 << i == 0 {
                u.caps = None;
            }
        }
        if self.units.iter().any(|u| u.caps.is_some()) {
            (self.slot_empty, self.waiting) = (false, false);
            self.state = State::Ready;
        } else if self.bot.is_some() {
            self.leave_attached(self.passed);
        } else if self.slot_empty {
            self.wait_for_medium();
        } else {
            self.fail(self.passed);
        }
    }

    /// End the data transfers of commands that failed without them.
    pub(super) fn end_data(&mut self, dev: &mut dyn UsbDevice) {
        let Some(p) = self.pipes.as_ref() else { return };
        let mut left = 0;
        for (l, lane) in self.lanes.iter().enumerate() {
            if self.cancel & 1 << l == 0 {
                continue;
            }
            let out = lane.run.is_some_and(|r| matches!(r.data, Data::Out { .. }));
            let pipe = if out { p.bout.id } else { p.bin.id };
            // Busy: it is still in the pipe's own ring, and there next time.
            if dev.stream_cancel(pipe as u32, l as u32 + 1).code == BUSY {
                left |= 1 << l;
            }
        }
        self.cancel = left;
    }

    /// Give it up for Bulk-Only: [`Msc::open`] closes these pipes and opens those. What was held runs again.
    pub(super) fn leave_attached(&mut self, why: Fail) {
        self.left_uas = Some(why);
        self.cancel = 0;
        for lane in self.lanes.iter_mut() {
            lane.run = None;
            if let Some(io) = lane.io.as_mut() {
                io.retried = false;
            }
        }
        (self.nluns, self.rewalk) = (0, false);
        if self.state == State::Probing && self.units.iter().any(|u| u.caps.is_some()) {
            // Bulk-Only looks for one disk. These are known.
            self.state = State::Ready;
        }
        if self.state == State::Probing {
            (self.lun, self.slot_empty, self.started, self.probe_recovered) = (0, false, false, false);
        }
        self.reopen = Some(why);
        self.submitted = true;
    }
}
