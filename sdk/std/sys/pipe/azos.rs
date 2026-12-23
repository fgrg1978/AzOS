// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `std::io::pipe` over the byte pipe of the native ABI (`azos_stdrt::native::pipe`): a shared region each side maps. The kernel is entered to make it, to sleep and to wake.

use azos_stdrt::native::pipe as native;
use azos_stdrt::HandleWord;

use crate::fmt;
use crate::io::{self, BorrowedCursor, IoSlice, IoSliceMut};
use crate::sync::Arc;
use crate::sys::map_status;

/// One end this process holds, given up with its last clone.
struct End(native::PipeEnd);

impl Drop for End {
    fn drop(&mut self) {
        let _ = native::close(self.0);
    }
}

/// A shared reference to one native pipe end.
#[derive(Clone)]
pub(crate) struct Pipe(Arc<End>);

/// Create the read and write ends of a native pipe.
pub(crate) fn pipe() -> io::Result<(Pipe, Pipe)> {
    let [read, write] = native::create().map_err(map_status)?;
    Ok((Pipe(Arc::new(End(read))), Pipe(Arc::new(End(write)))))
}

impl Pipe {
    /// The region to lend a child as a stream it reads or writes, whichever `reads` says. An end the other way round is refused: the child would be counted as what it is not.
    pub(in crate::sys) fn region(&self, reads: bool) -> io::Result<HandleWord> {
        match native::region_of(self.0.0) {
            Ok((region, end)) if matches!(end, native::End::Read) == reads => Ok(region),
            Ok(_) => Err(io::const_error!(io::ErrorKind::InvalidInput, "the wrong end of a pipe for this stream")),
            Err(e) => Err(map_status(e)),
        }
    }

    /// Clone the reference to this pipe end.
    pub(crate) fn try_clone(&self) -> io::Result<Self> {
        Ok(self.clone())
    }

    /// Read bytes from this end.
    pub(crate) fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        native::read(self.0.0, buf).map_err(map_status)
    }

    /// Read bytes into the unfilled part of a borrowed buffer.
    pub(crate) fn read_buf(&self, cursor: BorrowedCursor<'_>) -> io::Result<()> {
        crate::io::default_read_buf(|b| self.read(b), cursor)
    }

    /// Read into the first nonempty buffer.
    pub(crate) fn read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        crate::io::default_read_vectored(|b| self.read(b), bufs)
    }

    /// Whether reads use native scatter I/O.
    pub(crate) fn is_read_vectored(&self) -> bool {
        false
    }

    /// Read until EOF, appending bytes to the vector.
    pub(crate) fn read_to_end(&self, buf: &mut Vec<u8>) -> io::Result<usize> {
        let mut end = self;
        crate::io::default_read_to_end(&mut end, buf, None)
    }

    /// Write bytes to this end.
    pub(crate) fn write(&self, buf: &[u8]) -> io::Result<usize> {
        native::write(self.0.0, buf).map_err(map_status)
    }

    /// Write from the first nonempty buffer.
    pub(crate) fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        crate::io::default_write_vectored(|b| self.write(b), bufs)
    }

    /// Whether writes use native gather I/O.
    pub(crate) fn is_write_vectored(&self) -> bool {
        false
    }
}

#[unstable(feature = "std_internals", issue = "none")]
impl io::Read for &Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        Pipe::read(self, buf)
    }

    fn read_buf(&mut self, cursor: BorrowedCursor<'_>) -> io::Result<()> {
        Pipe::read_buf(self, cursor)
    }
}

impl fmt::Debug for Pipe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pipe").finish_non_exhaustive()
    }
}
