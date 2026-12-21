// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! GGUF v1–v3 parser. `no_std`, no allocation.
//!
//! Header and tensor info only, over a borrowed slice (a FAT32 file in a static
//! buffer, for example). KV metadata is skipped by its length.
//!
//! ```text
//! [4]  magic      : "GGUF"
//! [4]  version    : u32le  (1, 2 or 3)
//! [8]  n_tensors  : u64le
//! [8]  n_kv       : u64le
//! KV metadata × n_kv  (variable, skipped)
//! Tensor info  × n_tensors (name, n_dims, dims[], type, offset)
//! Padding to alignment (32 bytes on v3, 64 on v1 and v2)
//! Tensor data
//! ```

/// Most tensors one file may contain.
pub const MAX_TENSORS: usize = 32;
/// Longest tensor name, in bytes.
pub const MAX_KLEN: usize = 64;

/// GGML type tag. Values this parser does not know stay [`GgmlType::Unknown`].
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum GgmlType {
    F32    = 0,
    F16    = 1,
    Q4_0   = 2,
    Q4_1   = 3,
    Q8_0   = 8,
    Unknown = 255,
}

impl GgmlType {
    fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::F32,
            1 => Self::F16,
            2 => Self::Q4_0,
            3 => Self::Q4_1,
            8 => Self::Q8_0,
            _ => Self::Unknown,
        }
    }

    /// `(block_size, bytes_per_block)` for this type.
    pub fn block_params(self) -> (usize, usize) {
        match self {
            Self::F32    => (1,  4),
            Self::F16    => (1,  2),
            Self::Q4_0   => (32, 18),  // 2-byte f16 scale + 16 bytes nibbles
            Self::Q4_1   => (32, 20),  // scale + min + nibbles
            Self::Q8_0   => (32, 34),  // 2-byte f16 scale + 32 i8 values
            Self::Unknown => (1,  1),
        }
    }

    /// Bytes for `n` elements, rounded up to a whole block.
    pub fn byte_size(self, n: usize) -> usize {
        let (blk, bpb) = self.block_params();
        (n.saturating_add(blk - 1) / blk).saturating_mul(bpb)
    }
}

/// One tensor's fields from the file header.
#[derive(Clone, Copy)]
pub struct TensorInfo {
    pub name:      [u8; MAX_KLEN],
    pub name_len:  usize,
    pub n_dims:    u32,
    /// ggml axis order. `dims[0]` is innermost (columns), `dims[1]` is rows.
    pub dims:      [u64; 4],
    pub ggml_type: GgmlType,
    /// From the start of the tensor-data section, not from byte 0 of the file.
    pub offset:    u64,
}

impl TensorInfo {
    const fn empty() -> Self {
        TensorInfo {
            name: [0u8; MAX_KLEN], name_len: 0,
            n_dims: 0, dims: [0; 4],
            ggml_type: GgmlType::F32, offset: 0,
        }
    }

    pub fn name_bytes(&self) -> &[u8] { &self.name[..self.name_len] }

    /// Product of the first `n_dims` axes.
    pub fn n_elements(&self) -> usize {
        let mut n = 1usize;
        for i in 0..self.n_dims as usize { n = n.saturating_mul(self.dims[i] as usize); }
        n
    }
}

/// Parsed header. The tensor bytes stay in the borrowed slice.
pub struct GgufFile<'a> {
    data:        &'a [u8],
    /// First tensor byte, after the header and the alignment padding.
    data_offset: usize,
    tensors:     [TensorInfo; MAX_TENSORS],
    pub n_tensors: usize,
}

impl<'a> GgufFile<'a> {
    /// `None` when the magic, version, a count, or a walked field is bad.
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() < 24 { return None; }
        if &data[0..4] != b"GGUF" { return None; }

        let version   = u32_le(&data[4..]);
        let n_tensors = u64_le(&data[8..])  as usize;
        let n_kv      = u64_le(&data[16..]) as usize;

        if !(1..=3).contains(&version) { return None; }
        if n_tensors > MAX_TENSORS     { return None; }

        let mut pos = 24usize;

        // KV metadata is not read during inference.
        for _ in 0..n_kv {
            pos = skip_kv(data, pos)?;
        }

        let mut tensors = [TensorInfo::empty(); MAX_TENSORS];
        for i in 0..n_tensors {
            let (info, next) = parse_tensor_info(data, pos)?;
            tensors[i] = info;
            pos = next;
        }

        // v3 aligns tensor data to 32 bytes. v1 and v2 use 64.
        let align = if version >= 3 { 32usize } else { 64usize };
        let data_offset = (pos + align - 1) / align * align;

        Some(GgufFile { data, data_offset, tensors, n_tensors })
    }

    /// Raw bytes, element type, and element count for `name`.
    /// `None` if the name is absent or the span runs off the end of the slice.
    pub fn tensor_data(&self, name: &[u8]) -> Option<(&'a [u8], GgmlType, usize)> {
        for i in 0..self.n_tensors {
            let t = &self.tensors[i];
            if t.name_bytes() != name { continue; }
            let n     = t.n_elements();
            let bytes = t.ggml_type.byte_size(n);
            // `offset` and `bytes` come from the file, so either add can wrap.
            let start = self.data_offset.checked_add(t.offset as usize)?;
            let end   = start.checked_add(bytes)?;
            if end > self.data.len() { return None; }
            return Some((&self.data[start..end], t.ggml_type, n));
        }
        None
    }

    /// Header fields for `name`, when that tensor exists.
    pub fn tensor_info(&self, name: &[u8]) -> Option<&TensorInfo> {
        (0..self.n_tensors).find(|&i| self.tensors[i].name_bytes() == name)
                           .map(|i| &self.tensors[i])
    }
}

const GGUF_TYPE_UINT8:   u32 = 0;
const GGUF_TYPE_INT8:    u32 = 1;
const GGUF_TYPE_UINT16:  u32 = 2;
const GGUF_TYPE_INT16:   u32 = 3;
const GGUF_TYPE_UINT32:  u32 = 4;
const GGUF_TYPE_INT32:   u32 = 5;
const GGUF_TYPE_FLOAT32: u32 = 6;
const GGUF_TYPE_BOOL:    u32 = 7;
const GGUF_TYPE_STRING:  u32 = 8;
const GGUF_TYPE_ARRAY:   u32 = 9;
const GGUF_TYPE_UINT64:  u32 = 10;
const GGUF_TYPE_INT64:   u32 = 11;
const GGUF_TYPE_FLOAT64: u32 = 12;

fn kv_scalar_size(typ: u32) -> Option<usize> {
    Some(match typ {
        GGUF_TYPE_UINT8  | GGUF_TYPE_INT8  | GGUF_TYPE_BOOL    => 1,
        GGUF_TYPE_UINT16 | GGUF_TYPE_INT16                     => 2,
        GGUF_TYPE_UINT32 | GGUF_TYPE_INT32 | GGUF_TYPE_FLOAT32 => 4,
        GGUF_TYPE_UINT64 | GGUF_TYPE_INT64 | GGUF_TYPE_FLOAT64 => 8,
        _ => return None,
    })
}

fn skip_string(data: &[u8], pos: usize) -> Option<usize> {
    if pos + 8 > data.len() { return None; }
    let len = u64_le(&data[pos..]) as usize;
    let end = pos.checked_add(8)?.checked_add(len)?;
    if end > data.len() { return None; }
    Some(end)
}

fn skip_kv(data: &[u8], pos: usize) -> Option<usize> {
    let pos = skip_string(data, pos)?;          // key
    if pos + 4 > data.len() { return None; }
    let vtype = u32_le(&data[pos..]);
    let pos = pos + 4;

    match vtype {
        GGUF_TYPE_STRING => skip_string(data, pos),
        GGUF_TYPE_ARRAY => {
            if pos + 12 > data.len() { return None; }
            let elem_type = u32_le(&data[pos..]);
            let count     = u64_le(&data[pos + 4..]) as usize;
            let pos = pos + 12;
            if elem_type == GGUF_TYPE_STRING {
                let mut p = pos;
                for _ in 0..count { p = skip_string(data, p)?; }
                Some(p)
            } else {
                let esz = kv_scalar_size(elem_type)?;
                // `count` is a raw file `u64`. With `count = u64::MAX` and a one-byte
                // element, `checked_mul` returns `Some(usize::MAX)` and a bare
                // `pos + that` overflows. Release sets `overflow-checks = true`
                // and `panic = "abort"`, so the add resets the board. The kernel
                // reads this file at every boot.
                let end = pos.checked_add(count.checked_mul(esz)?)?;
                if end > data.len() { return None; }
                Some(end)
            }
        }
        _ => {
            let sz = kv_scalar_size(vtype)?;
            // Cannot overflow today (`pos` stays in the slice, `sz` is at most 8).
            // Still checked, so this line does not rely on a later reader rejecting the span.
            pos.checked_add(sz)
        }
    }
}

fn parse_tensor_info(data: &[u8], pos: usize) -> Option<(TensorInfo, usize)> {
    if pos + 8 > data.len() { return None; }
    let name_len = u64_le(&data[pos..]) as usize;
    let pos = pos + 8;
    if name_len > MAX_KLEN || pos + name_len > data.len() { return None; }

    let mut info = TensorInfo::empty();
    info.name[..name_len].copy_from_slice(&data[pos..pos + name_len]);
    info.name_len = name_len;
    let pos = pos + name_len;

    if pos + 4 > data.len() { return None; }
    let n_dims = u32_le(&data[pos..]);
    if n_dims as usize > info.dims.len() { return None; }
    info.n_dims = n_dims;
    let pos = pos + 4;

    let nd = n_dims as usize;
    if pos + 8 * nd > data.len() { return None; }
    for i in 0..nd.min(4) { info.dims[i] = u64_le(&data[pos + i * 8..]); }
    let pos = pos + 8 * nd;

    if pos + 4 > data.len() { return None; }
    info.ggml_type = GgmlType::from_u32(u32_le(&data[pos..]));
    let pos = pos + 4;

    if pos + 8 > data.len() { return None; }
    info.offset = u64_le(&data[pos..]);
    let pos = pos + 8;

    Some((info, pos))
}

#[inline(always)]
pub(crate) fn u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[inline(always)]
pub(crate) fn u64_le(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}
