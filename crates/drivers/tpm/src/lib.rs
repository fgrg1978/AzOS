// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! TPM 2.0 driver core: the TIS/FIFO and CRB interfaces and the commands.
//!
//! [`tis::TisRegs`] reaches the registers over an `azos_drvkit::Mmio` window ([`mmio::MmioTis`])
//! or SPI with the PTP framing ([`spi::SpiTis`]); a [`Transport`] ([`tis::Tis`], the FIFO
//! protocol, or [`crb::Crb`], over `azos_drvkit::Mmio` windows too) carries one command per
//! `transmit`; [`wire`] checks every size it reads against what is left; [`tpm::Tpm`] is the API.
//! The caller supplies the window, the bus and the clock.
//! Not here: the ACPI `_DSM` some CRB start methods want (it needs AML), interrupts
//! and key hierarchy management.
#![no_std]
#![forbid(unsafe_code)]

pub mod acpi;
pub mod approval;
pub mod crb;
pub mod eventlog;
pub mod gate;
pub mod measurement;
pub mod mmio;
pub mod policy;
pub mod root;
pub mod salted;
pub mod session;
pub mod spi;
pub mod tis;
pub mod tpm;
pub mod wire;

/// One command interface below [`tpm::Tpm`]: [`tis::Tis`] or [`crb::Crb`].
pub trait Transport {
    fn probe(&mut self) -> Result<tis::DeviceInfo, Error>;
    /// The command's size field must equal `cmd.len()`; the response's is checked against 10
    /// and `rsp.len()` before any byte past the header is read.
    fn transmit(&mut self, cmd: &[u8], rsp: &mut [u8], dur: tis::Duration) -> Result<usize, Error>;
    /// Wait `us` on the interface's clock (the pause before a retry).
    fn pause_us(&mut self, us: u32);
    /// Where the TPM answers. Only an interface that is on the die by construction says [`Bus::OnDie`].
    fn bus(&self) -> Bus {
        Bus::Discrete
    }
}

/// Where a TPM answers, for what its random bytes are worth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bus {
    /// In the package: the firmware TPM behind a CRB.
    OnDie,
    /// On a board bus (LPC, SPI, I2C), which an interposer can read and answer on.
    Discrete,
}

impl Bus {
    /// May GetRandom's bytes be credited to the entropy pool? Bytes from a board bus seed the very pool that keys the salted session protecting that bus, so only where the board declares the bus trusted.
    pub const fn credits(self, bus_trusted: bool) -> bool {
        matches!(self, Bus::OnDie) || bus_trusted
    }
}

/// An MMIO window that cannot answer, a failed SPI transfer, or a SPI wait that never ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BusError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    /// `ACCESS.activeLocality` after a locality request.
    Locality,
    CommandReady,
    Burst,
    StsValid,
    /// `STS.dataAvail`: the command is still executing.
    DataAvail,
    /// CRB `CTRL_START` back to 0: the command is still executing.
    Start,
    Idle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Bus,
    /// ACCESS reads all ones, or never becomes valid.
    NoDevice,
    /// The device is a TPM 1.2 (or reports no TPM family at all).
    NotTpm2,
    Timeout(Wait),
    BadLocality,
    /// Shorter than a header, larger than the driver's buffer, or a size field not its length.
    BadCommand,
    /// `expect` cleared before the last command byte, or still set after it.
    ExpectMismatch,
    /// The header is shorter than 10 bytes, or its size does not fit the caller's buffer.
    BadResponseSize,
    /// `dataAvail` dropped before the response was complete.
    Truncated,
    /// `dataAvail` is still set after the last response byte.
    TrailingData,
    /// Wrong tag, a size that overruns the response, or an unexpected count.
    Malformed,
    Tpm(u32),
    /// CRB `CTRL_STS.tpmSts`: fatal until the TPM is reset.
    Fatal,
    /// Refused before sending: a PCR above 23, or an NV payload or auth over the buffer.
    BadArgument,
    /// An existing NV index lacks the attributes, size, name algorithm or policy the driver
    /// would have defined: someone else made it, so it is not ours.
    NvMismatch,
    /// The caller's random source is not seeded: no session is started with guessable values.
    NoEntropy,
    /// A response's session HMAC does not verify, or the null hierarchy's key changed.
    Integrity,
    /// An approval of another image, or with a floor condition this build does not use.
    BadApproval,
}

impl Error {
    /// Another try may do better: bytes were lost or changed on the way, or the TPM answers "not now" (a warning code). What it
    /// says of an index, and what this boot lacks, stays as it is.
    pub const fn may_pass(self) -> bool {
        match self {
            Error::Bus | Error::NoDevice | Error::Timeout(_) | Error::BadLocality | Error::ExpectMismatch | Error::BadResponseSize
            | Error::Truncated | Error::TrailingData | Error::Malformed | Error::Integrity => true,
            Error::Tpm(rc) => rc & (wire::RC_WARN | wire::RC_FORMAT_1) == wire::RC_WARN,
            Error::NotTpm2 | Error::BadCommand | Error::Fatal | Error::BadArgument | Error::NvMismatch | Error::NoEntropy
            | Error::BadApproval => false,
        }
    }
}
