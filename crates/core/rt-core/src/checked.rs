// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The safe forms of [`invoke`](super::invoke). Each one builds only for an op whose words are what its arguments are, by the ABI's own table ([`op_shape`]); an op that keeps or remaps memory fits none and goes through the raw call.

use azos_abi::cap::HandleWord;
use azos_abi::error::Status;
use azos_abi::invoke::{op_shape, DomainMemory, Word, INVOKE_REG_WORDS};
use azos_abi::ipc_msg::MsgDesc;
use azos_abi::net::{SockAddr, SOCKADDR_LEN};
use azos_abi::syscall_nr::SYS_INVOKE;

use super::{invoke, syscall3};

/// What an `invoke` answers: its value and four reply words.
pub type Reply = (isize, [u64; 4]);

const fn same(a: Word, b: Word) -> bool {
    match (a, b) {
        (Word::Value, Word::Value) | (Word::Reads, Word::Reads) | (Word::Writes, Word::Writes) => true,
        (Word::Len, Word::Len) | (Word::Handles, Word::Handles) | (Word::Name, Word::Name) => true,
        (Word::Given(a), Word::Given(b)) | (Word::Answer(a), Word::Answer(b)) => a == b,
        _ => false,
    }
}

/// Does op `op` name the words `args`, in that order, and then only plain values?
pub(crate) const fn fits(op: u16, args: &[&[Word]]) -> bool {
    let Some(shape) = op_shape(op) else { return false };
    let mut at = 0;
    let mut i = 0;
    while i < args.len() {
        let mut j = 0;
        while j < args[i].len() {
            if at == shape.len() || at == INVOKE_REG_WORDS || !same(args[i][j], shape[at]) {
                return false;
            }
            at += 1;
            j += 1;
        }
        i += 1;
    }
    while at < shape.len() {
        if !same(shape[at], Word::Value) {
            return false;
        }
        at += 1;
    }
    true
}

/// `invoke` of an op whose words name no memory.
#[inline(always)]
pub fn invoke_values<const OP: u16>(handle: HandleWord, w: [u64; 4]) -> Reply {
    const { assert!(fits(OP, &[]), "a word of this op names memory") };
    // SAFETY: no word of the op names memory.
    unsafe { invoke(handle, OP, w) }
}

/// The descriptor form of [`invoke_values`]: `*desc` carries the words in, more than the registers take, and the reply out.
#[inline(always)]
pub fn invoke_desc_values<const OP: u16>(handle: HandleWord, desc: &mut MsgDesc) -> isize {
    const { assert!(fits(OP, &[]), "a word of this op names memory") };
    // SAFETY: no word of the op names memory, and the descriptor is this call's for its whole length.
    unsafe { syscall3(SYS_INVOKE, handle as u64, OP as u64, desc as *mut MsgDesc as u64) }
}

/// `invoke` of an op that reads `bytes`; `w2` and `w3` are its other words.
#[inline(always)]
pub fn invoke_reads<const OP: u16>(handle: HandleWord, bytes: &[u8], w2: u64, w3: u64) -> Reply {
    const { assert!(fits(OP, &[&[Word::Reads, Word::Len]]), "this op does not read `w1` bytes at `w0`") };
    // SAFETY: the op reads `w1` bytes at `w0`, borrowed for the call.
    unsafe { invoke(handle, OP, [bytes.as_ptr() as u64, bytes.len() as u64, w2, w3]) }
}

/// `invoke` of an op that writes into `buf`; `w2` and `w3` are its other words.
#[inline(always)]
pub fn invoke_writes<const OP: u16>(handle: HandleWord, buf: &mut [u8], w2: u64, w3: u64) -> Reply {
    const { assert!(fits(OP, &[&[Word::Writes, Word::Len]]), "this op does not write `w1` bytes at `w0`") };
    // SAFETY: the op writes at most `w1` bytes at `w0`, borrowed for the call.
    unsafe { invoke(handle, OP, [buf.as_mut_ptr() as u64, buf.len() as u64, w2, w3]) }
}

/// `invoke` of an op on the entry `name`; `w1` and `w2` are its other words. A name without its NUL is `Invalid`, before the trap: the kernel would read past it.
#[inline(always)]
pub fn invoke_name<const OP: u16>(handle: HandleWord, name: &[u8], w1: u64, w2: u64) -> Reply {
    const { assert!(fits(OP, &[&[Word::Name]]), "this op does not read a name at `w0`") };
    let Some(name) = Name::new(name) else { return (Status::Invalid.to_syscall_ret() as isize, [0; 4]) };
    // SAFETY: the op reads `w0` up to its NUL, which a `Name` holds.
    unsafe { invoke(handle, OP, [name.0.as_ptr() as u64, w1, w2, 0]) }
}

/// `invoke` of an op by its arguments, each one the memory or the value its words are: a number, a slice, a [`Name`], or the one
/// record the op reads or writes, of its exact size. Words the arguments leave out are 0.
#[inline(always)]
pub fn invoke_args<const OP: u16, A: Args>(handle: HandleWord, args: A) -> Reply {
    const { assert!(fits(OP, A::SHAPE), "these are not the words of this op") };
    let mut w = Words { w: [0; INVOKE_REG_WORDS], n: 0 };
    args.put(&mut w);
    // SAFETY: each address is of memory `args` borrows for the call, as large as the op takes it to be and writable where it writes.
    unsafe { invoke(handle, OP, w.w) }
}

/// The name of an entry, which holds its NUL.
#[derive(Clone, Copy)]
pub struct Name<'a>(&'a [u8]);

impl<'a> Name<'a> {
    /// `None` without a NUL. What follows the first one is not part of the name.
    #[inline(always)]
    pub fn new(name: &'a [u8]) -> Option<Self> {
        (name.last() == Some(&0) || name.contains(&0)).then_some(Self(name))
    }
}

use args::{Args, Words};

/// Public traits no other crate can name, so the only shapes are the ones here.
mod args {
    use super::*;

    pub struct Words {
        pub w: [u64; INVOKE_REG_WORDS],
        pub n: usize,
    }

    impl Words {
        #[inline(always)]
        fn put(&mut self, word: u64) {
            self.w[self.n] = word;
            self.n += 1;
        }
    }

    pub trait Arg {
        const SHAPE: &'static [Word];
        fn put(self, w: &mut Words);
    }

    impl Arg for u64 {
        const SHAPE: &'static [Word] = &[Word::Value];
        #[inline(always)]
        fn put(self, w: &mut Words) {
            w.put(self);
        }
    }

    impl Arg for Name<'_> {
        const SHAPE: &'static [Word] = &[Word::Name];
        #[inline(always)]
        fn put(self, w: &mut Words) {
            w.put(self.0.as_ptr() as u64);
        }
    }

    impl Arg for &[u8] {
        const SHAPE: &'static [Word] = &[Word::Reads, Word::Len];
        #[inline(always)]
        fn put(self, w: &mut Words) {
            w.put(self.as_ptr() as u64);
            w.put(self.len() as u64);
        }
    }

    impl Arg for &mut [u8] {
        const SHAPE: &'static [Word] = &[Word::Writes, Word::Len];
        #[inline(always)]
        fn put(self, w: &mut Words) {
            w.put(self.as_mut_ptr() as u64);
            w.put(self.len() as u64);
        }
    }

    /// The kernel writes whole words of it, or none.
    impl Arg for &mut DomainMemory {
        const SHAPE: &'static [Word] = &[Word::Writes, Word::Len];
        #[inline(always)]
        fn put(self, w: &mut Words) {
            w.put(self as *mut DomainMemory as u64);
            w.put(size_of::<DomainMemory>() as u64);
        }
    }

    /// Without a list both words are 0.
    #[cfg(target_pointer_width = "64")]
    impl Arg for Option<&[HandleWord]> {
        const SHAPE: &'static [Word] = &[Word::Reads, Word::Handles];
        #[inline(always)]
        fn put(self, w: &mut Words) {
            w.put(self.map_or(0, |list| list.as_ptr() as u64));
            w.put(self.map_or(0, |list| list.len() as u64));
        }
    }

    impl<const N: usize> Arg for &[u8; N] {
        const SHAPE: &'static [Word] = &[Word::Given(N)];
        #[inline(always)]
        fn put(self, w: &mut Words) {
            w.put(self.as_ptr() as u64);
        }
    }

    impl<const N: usize> Arg for &mut [u8; N] {
        const SHAPE: &'static [Word] = &[Word::Answer(N)];
        #[inline(always)]
        fn put(self, w: &mut Words) {
            w.put(self.as_mut_ptr() as u64);
        }
    }

    impl Arg for &SockAddr {
        const SHAPE: &'static [Word] = &[Word::Given(SOCKADDR_LEN)];
        #[inline(always)]
        fn put(self, w: &mut Words) {
            w.put(self as *const SockAddr as u64);
        }
    }

    /// Every field is bytes, so whatever the kernel writes is an address. `None`: not told.
    impl Arg for Option<&mut SockAddr> {
        const SHAPE: &'static [Word] = &[Word::Answer(SOCKADDR_LEN)];
        #[inline(always)]
        fn put(self, w: &mut Words) {
            w.put(self.map_or(0, |at| at as *mut SockAddr as u64));
        }
    }

    pub trait Args {
        const SHAPE: &'static [&'static [Word]];
        fn put(self, w: &mut Words);
    }

    macro_rules! args {
        ($(($($t:ident $i:tt),+))+) => { $(
            impl<$($t: Arg),+> Args for ($($t,)+) {
                const SHAPE: &'static [&'static [Word]] = &[$($t::SHAPE),+];
                #[inline(always)]
                fn put(self, w: &mut Words) {
                    $( self.$i.put(w); )+
                }
            }
        )+ };
    }
    args! { (A 0) (A 0, B 1) (A 0, B 1, C 2) }
}
