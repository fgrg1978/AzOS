// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The operations the overwriting rings do on an atomic word. The slot functions are generic over it:
//! rings-tests brings words of its own and runs those functions under every order of their steps.

use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

pub(crate) trait Word {
    type V: Copy;
    fn load(&self, order: Ordering) -> Self::V;
    fn store(&self, v: Self::V, order: Ordering);
    fn compare_exchange(&self, old: Self::V, new: Self::V, ok: Ordering, err: Ordering) -> Result<Self::V, Self::V>;
    fn fetch_add(&self, v: Self::V, order: Ordering) -> Self::V;
    fn fence(&self, order: Ordering);
}

impl<W: Word> Word for &W {
    type V = W::V;
    #[inline(always)]
    fn load(&self, order: Ordering) -> W::V {
        (**self).load(order)
    }
    #[inline(always)]
    fn store(&self, v: W::V, order: Ordering) {
        (**self).store(v, order)
    }
    #[inline(always)]
    fn compare_exchange(&self, old: W::V, new: W::V, ok: Ordering, err: Ordering) -> Result<W::V, W::V> {
        (**self).compare_exchange(old, new, ok, err)
    }
    #[inline(always)]
    fn fetch_add(&self, v: W::V, order: Ordering) -> W::V {
        (**self).fetch_add(v, order)
    }
    #[inline(always)]
    fn fence(&self, order: Ordering) {
        (**self).fence(order)
    }
}

macro_rules! word {
    ($($atomic:ident $v:ty),*) => {$(
        impl Word for $atomic {
            type V = $v;
            #[inline(always)]
            fn load(&self, order: Ordering) -> $v {
                $atomic::load(self, order)
            }
            #[inline(always)]
            fn store(&self, v: $v, order: Ordering) {
                $atomic::store(self, v, order)
            }
            #[inline(always)]
            fn compare_exchange(&self, old: $v, new: $v, ok: Ordering, err: Ordering) -> Result<$v, $v> {
                $atomic::compare_exchange(self, old, new, ok, err)
            }
            #[inline(always)]
            fn fetch_add(&self, v: $v, order: Ordering) -> $v {
                $atomic::fetch_add(self, v, order)
            }
            #[inline(always)]
            fn fence(&self, order: Ordering) {
                fence(order)
            }
        }
    )*};
}
word!(AtomicU32 u32, AtomicU64 u64);
