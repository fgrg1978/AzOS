// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host stand-in for `azos_libsys`: the names `azos_posix_compat` takes from it. An `invoke` goes to the rt-core stand-in's recorder; the typed file and pipe calls are not exercised by this suite and refuse to run.

pub use azos_abi::call_error;
pub use azos_abi::cap::{targets, Cap, CapRef};
pub use azos_abi::error::Status;
pub use azos_abi::fs::Stat;
pub use azos_abi::invoke as invoke_abi;
pub use azos_abi::syscall_nr::IO_MAX_BYTES;
pub use azos_rt_core::{invoke_reads, invoke_values, invoke_writes};

pub mod pipe {
    use azos_abi::call_error::IoError;

    pub use azos_rt_core::pipe_end::PipeEnd;

    pub fn read(_: PipeEnd, _buf: &mut [u8]) -> Result<usize, IoError> {
        unreachable!("no pipe in this suite")
    }

    pub fn write(_: PipeEnd, _buf: &[u8]) -> Result<usize, IoError> {
        unreachable!("no pipe in this suite")
    }

    pub fn close(_: PipeEnd) -> Result<(), IoError> {
        unreachable!("no pipe in this suite")
    }

    pub fn adopt_role(_: azos_abi::cap::HandleWord, _: azos_abi::ushell::Role) -> Option<PipeEnd> {
        unreachable!("no pipe in this suite")
    }
}

pub mod caps {
    pub fn close(_: azos_abi::cap::HandleWord) -> Result<(), azos_abi::call_error::TableError> {
        unreachable!("no handle is closed in this suite")
    }
}

pub mod fs {
    use azos_abi::call_error::FsError;
    use azos_abi::cap::{targets::Dir, CapRef};
    use azos_abi::fs::Stat;

    pub fn beneath_root(_path: &[u8]) -> Result<(CapRef<'static, Dir>, &[u8]), FsError> {
        unreachable!("no path call in this suite")
    }

    pub fn stat_at(_dir: CapRef<'_, Dir>, _name: &[u8]) -> Result<Stat, FsError> {
        unreachable!("no path call in this suite")
    }

    pub fn mkdir_at(_dir: CapRef<'_, Dir>, _name: &[u8]) -> Result<(), FsError> {
        unreachable!("no path call in this suite")
    }

    pub fn unlink_at(_dir: CapRef<'_, Dir>, _name: &[u8]) -> Result<(), FsError> {
        unreachable!("no path call in this suite")
    }

    pub fn rmdir_at(_dir: CapRef<'_, Dir>, _name: &[u8]) -> Result<(), FsError> {
        unreachable!("no path call in this suite")
    }

    pub fn rename_at(_dir: CapRef<'_, Dir>, _from: &[u8], _to: &[u8]) -> Result<(), FsError> {
        unreachable!("no path call in this suite")
    }

    pub fn truncate_at(_dir: CapRef<'_, Dir>, _name: &[u8], _len: u64) -> Result<(), FsError> {
        unreachable!("no path call in this suite")
    }

    pub fn statfs_at(_dir: CapRef<'_, Dir>, _name: &[u8], _out: &mut [u8]) -> Result<(), FsError> {
        unreachable!("no path call in this suite")
    }
}
