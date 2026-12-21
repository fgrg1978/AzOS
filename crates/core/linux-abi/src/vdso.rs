// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The Linux vDSO object the kernel maps into a Linux process: what is checked before its bytes are sealed, and where it lies.

/// Where the object is mapped: the first page after the runtime's window, inside the vDSO's 2 MiB slot.
pub const LINUX_VDSO_BASE: usize = azos_abi::foreign::RUNTIME_LIMIT;

/// The most pages the object may take.
pub const MAX_PAGES: usize = 16;

const ET_DYN: u16 = 3;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

fn rd16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o.checked_add(2)?)?.try_into().ok()?))
}
fn rd32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}
fn rd64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o.checked_add(8)?)?.try_into().ok()?))
}

/// Pages of `page` bytes the object takes when mapped from file offset 0 at [`LINUX_VDSO_BASE`], or `None` when it is not
/// the one-segment shape the C library maps from `AT_SYSINFO_EHDR`: a 64-bit little-endian `ET_DYN` of `machine`, one
/// `PT_LOAD` at address 0 and offset 0 that is read-execute and lies inside the file, one `PT_DYNAMIC`, no writable segment.
pub fn object_pages(img: &[u8], machine: u16, page: usize) -> Option<usize> {
    if img.get(0..4)? != b"\x7fELF" || *img.get(4)? != 2 || *img.get(5)? != 1 {
        return None;
    }
    if rd16(img, 16)? != ET_DYN || rd16(img, 18)? != machine || page == 0 {
        return None;
    }
    let phoff = usize::try_from(rd64(img, 32)?).ok()?;
    let (phent, phnum) = (rd16(img, 54)? as usize, rd16(img, 56)? as usize);
    if phent < 56 || phnum == 0 {
        return None;
    }
    let (mut loads, mut dynamic) = (0, 0);
    for i in 0..phnum {
        let ph = phoff.checked_add(i.checked_mul(phent)?)?;
        let (kind, flags) = (rd32(img, ph)?, rd32(img, ph + 4)?);
        match kind {
            PT_LOAD => {
                let (off, va) = (rd64(img, ph + 8)?, rd64(img, ph + 16)?);
                let (filesz, memsz) = (usize::try_from(rd64(img, ph + 32)?).ok()?, usize::try_from(rd64(img, ph + 40)?).ok()?);
                if flags != PF_R | PF_X || off != 0 || va != 0 || filesz == 0 || filesz > memsz || memsz > img.len() {
                    return None;
                }
                loads += 1;
            }
            PT_DYNAMIC => dynamic += 1,
            _ if flags & PF_W != 0 && flags & PF_X != 0 => return None,
            _ => {}
        }
    }
    if loads != 1 || dynamic != 1 {
        return None;
    }
    let pages = img.len().div_ceil(page);
    (pages <= MAX_PAGES).then_some(pages)
}
