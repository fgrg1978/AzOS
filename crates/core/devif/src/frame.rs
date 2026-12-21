// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Frames of a camera, on `frame.<n>`. [`Frame::next`] copies the newest frame the task has not taken into a memory object the task made. Frames stay in the kernel pool, so a task cannot write a frame another reader will read or keep one after the pool reuses its buffer, and the kernel never has to take a mapping back.
//! The first `next` makes the task a reader of frames committed after that, and the camera captures while somebody reads. `FRAME_READERS` slots. The kernel's sender to the companion is not counted. Under `FRAME_POOL_BACKPRESSURE` a reader that stops reading holds capture for every reader until [`Frame::close`] or it exits. `READ` is required, plus the class's `cam` effect. Only a class an `[envelope.NAME]` row of kind `cam` names at a level other than `contained` has it. Grant, each refusal and the first frame are `cam-capture` records.

use crate::outcome::Out;
use azos_idl::{azos_interface, Cap, Reader, Wire, Writer};

/// Interface id, ASCII "FRAM".
pub const FRAME_ID: u32 = 0x4652_414D;

/// Cameras the interface names: `frame.0`.
pub const CAMERAS: u32 = 1;

/// A read-write memory object of at least [`Frame::buffer_bytes`] bytes. Any kind of frames. Anonymous is enough: the kernel copies page by page. Shared for one call, and it stays in the caller's table.
pub struct FrameBuf;

/// `reason` of a `cam-capture` decision record (`azos_decision::Rule::CamCapture`).
pub mod reason {
    /// The task became a reader.
    pub const GRANTED: u32 = 0;
    /// Its class has no `cam` effect.
    pub const NO_EFFECT: u32 = 1;
    /// Every reader slot is taken.
    pub const NO_SLOT: u32 = 2;
    /// The task read its first frame.
    pub const FIRST_FRAME: u32 = 3;
    /// The pool could not be made.
    pub const POOL: u32 = 4;
    /// The indicator that a camera is live is not available.
    pub const NO_INDICATOR: u32 = 5;
}

/// What the bytes of a frame are ([`Meta::format`]).
pub mod format {
    /// A baseline JPEG. The size is in its header.
    pub const JPEG: u32 = 0;
    /// Packed YUV 4:2:2 (`Y0 U Y1 V` per two pixels), `2 * width * height` bytes.
    pub const YUYV: u32 = 1;
}

/// The frame [`Frame::next`] copied.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Meta {
    /// Bytes copied to the start of the buffer.
    pub len: u32,
    /// Frames committed since this reader's previous one that it never took.
    pub skipped: u32,
    /// Sequence number (1, 2, ...). The same for every reader.
    pub seq: u64,
    /// When the frame was acquired, nanoseconds on the vDSO clock. 0 means unknown.
    pub acq_ns: u64,
    /// One of [`format`].
    pub format: u32,
    /// Pixels per row and rows, `width << 16 | height`. 0 when the bytes carry their own size (a JPEG).
    pub size: u32,
}

impl Wire for Meta {
    const WORDS: usize = 6;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.len.put(w);
        self.skipped.put(w);
        self.seq.put(w);
        self.acq_ns.put(w);
        self.format.put(w);
        self.size.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        Meta {
            len: u32::get(r),
            skipped: u32::get(r),
            seq: u64::get(r),
            acq_ns: u64::get(r),
            format: u32::get(r),
            size: u32::get(r),
        }
    }
}

#[azos_interface(id = 0x4652_414D, level = 1)]
pub trait Frame {
    /// Least size of the buffer [`Frame::next`] takes, in bytes: the biggest frame the camera's pool holds (Kconfig `FRAME_BYTES`). Needs `READ`.
    #[idempotent]
    fn buffer_bytes(&self) -> Out<u32>;
    /// Copy the newest frame this task has not taken into `buf`, and make the task a reader if it is not one. `NOT_READY` while there is none (no buffers, or no frame newer than the reader's).
    /// `DENIED` without `READ`. `NO_RESOURCE` for an instance the topology does not name. `REFUSED` when the task's class has no `cam` effect. `BUSY` when every reader slot is taken. `BAD_ARGUMENT` when the handle is not a memory object or is too small. `UNSUPPORTED` when the kernel cannot write the object. `FAULT` when the copy failed. A refused call takes no frame.
    fn next(&mut self, buf: Cap<FrameBuf>) -> Out<Meta>;
    /// End this task's reading. The camera stops waiting for it. Nothing to end is not an error. Needs `READ`.
    #[idempotent]
    fn close(&mut self) -> Out<()>;
}
