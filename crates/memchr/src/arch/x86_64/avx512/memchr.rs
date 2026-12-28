/*!
Native 512-bit AVX-512 (`avx512f` + `avx512bw`) implementations of `memchr` and friends.

Uses hardware `k`-mask predicates (`_mm512_cmpeq_epi8_mask` -> `u64`) directly
without intermediate ZMM<->GPR movemask round-trips, plus masked `< 64B` loads
(`_mm512_maskz_loadu_epi8`) for short slices and tails.
*/

use core::arch::x86_64::{
    __m512i, _mm512_cmpeq_epi8_mask, _mm512_load_si512, _mm512_loadu_si512,
    _mm512_maskz_loadu_epi8, _mm512_set1_epi8,
};

use crate::{arch::generic::memchr as generic, ext::Pointer};

const BYTES: usize = 64;
const LOOP_BYTES: usize = 4 * BYTES;

#[inline(always)]
fn last_offset(mask: u64) -> usize {
    debug_assert!(mask != 0);
    63 - (mask.leading_zeros() as usize)
}

#[inline]
pub fn is_available() -> bool {
    #[cfg(not(target_feature = "sse2"))]
    {
        false
    }
    #[cfg(target_feature = "sse2")]
    {
        #[cfg(all(
            target_feature = "avx2",
            target_feature = "avx512f",
            target_feature = "avx512bw",
            target_feature = "popcnt"
        ))]
        {
            true
        }
        #[cfg(not(all(
            target_feature = "avx2",
            target_feature = "avx512f",
            target_feature = "avx512bw",
            target_feature = "popcnt"
        )))]
        {
            #[cfg(feature = "std")]
            {
                std::is_x86_feature_detected!("avx2")
                    && std::is_x86_feature_detected!("avx512f")
                    && std::is_x86_feature_detected!("avx512bw")
                    && std::is_x86_feature_detected!("popcnt")
            }
            #[cfg(not(feature = "std"))]
            {
                false
            }
        }
    }
}

#[target_feature(enable = "avx512f", enable = "avx512bw")]
#[inline]
unsafe fn find_raw_avx512(
    start: *const u8,
    end: *const u8,
    eq: impl Fn(__m512i) -> u64,
) -> Option<*const u8> {
    if start >= end {
        return None;
    }
    let len = end.distance(start);
    if len < BYTES {
        let k = u64::MAX >> (BYTES - len);
        let m = eq(_mm512_maskz_loadu_epi8(k, start.cast())) & k;
        return (m != 0).then(|| start.add(m.trailing_zeros() as usize));
    }

    let m = eq(_mm512_loadu_si512(start.cast()));
    if m != 0 {
        return Some(start.add(m.trailing_zeros() as usize));
    }

    let mut cur = start.add(BYTES - (start as usize & (BYTES - 1)));
    debug_assert!(cur > start && cur <= end);

    while end.distance(cur) >= LOOP_BYTES {
        debug_assert_eq!(0, cur as usize & (BYTES - 1));
        let m0 = eq(_mm512_load_si512(cur.cast()));
        let m1 = eq(_mm512_load_si512(cur.add(BYTES).cast()));
        let m2 = eq(_mm512_load_si512(cur.add(2 * BYTES).cast()));
        let m3 = eq(_mm512_load_si512(cur.add(3 * BYTES).cast()));
        if (m0 | m1 | m2 | m3) != 0 {
            if m0 != 0 {
                return Some(cur.add(m0.trailing_zeros() as usize));
            }
            if m1 != 0 {
                return Some(cur.add(BYTES + m1.trailing_zeros() as usize));
            }
            if m2 != 0 {
                return Some(
                    cur.add(2 * BYTES + m2.trailing_zeros() as usize),
                );
            }
            return Some(cur.add(3 * BYTES + m3.trailing_zeros() as usize));
        }
        cur = cur.add(LOOP_BYTES);
    }

    while end.distance(cur) >= BYTES {
        debug_assert_eq!(0, cur as usize & (BYTES - 1));
        let m = eq(_mm512_load_si512(cur.cast()));
        if m != 0 {
            return Some(cur.add(m.trailing_zeros() as usize));
        }
        cur = cur.add(BYTES);
    }

    if cur < end {
        let tail = end.sub(BYTES);
        let m = eq(_mm512_loadu_si512(tail.cast()));
        if m != 0 {
            return Some(tail.add(m.trailing_zeros() as usize));
        }
    }
    None
}

#[target_feature(enable = "avx512f", enable = "avx512bw")]
#[inline]
unsafe fn rfind_raw_avx512(
    start: *const u8,
    end: *const u8,
    eq: impl Fn(__m512i) -> u64,
) -> Option<*const u8> {
    if start >= end {
        return None;
    }
    let len = end.distance(start);
    if len < BYTES {
        let k = u64::MAX >> (BYTES - len);
        let m = eq(_mm512_maskz_loadu_epi8(k, start.cast())) & k;
        return (m != 0).then(|| start.add(last_offset(m)));
    }

    let tail = end.sub(BYTES);
    let m = eq(_mm512_loadu_si512(tail.cast()));
    if m != 0 {
        return Some(tail.add(last_offset(m)));
    }

    let rem = end as usize & (BYTES - 1);
    let mut cur = if rem == 0 { tail } else { end.sub(rem) };
    debug_assert!(cur >= start && cur < end);

    while cur.distance(start) >= LOOP_BYTES {
        cur = cur.sub(LOOP_BYTES);
        debug_assert_eq!(0, cur as usize & (BYTES - 1));
        let m3 = eq(_mm512_load_si512(cur.add(3 * BYTES).cast()));
        let m2 = eq(_mm512_load_si512(cur.add(2 * BYTES).cast()));
        let m1 = eq(_mm512_load_si512(cur.add(BYTES).cast()));
        let m0 = eq(_mm512_load_si512(cur.cast()));
        if (m0 | m1 | m2 | m3) != 0 {
            if m3 != 0 {
                return Some(cur.add(3 * BYTES + last_offset(m3)));
            }
            if m2 != 0 {
                return Some(cur.add(2 * BYTES + last_offset(m2)));
            }
            if m1 != 0 {
                return Some(cur.add(BYTES + last_offset(m1)));
            }
            return Some(cur.add(last_offset(m0)));
        }
    }

    while cur.distance(start) >= BYTES {
        cur = cur.sub(BYTES);
        debug_assert_eq!(0, cur as usize & (BYTES - 1));
        let m = eq(_mm512_load_si512(cur.cast()));
        if m != 0 {
            return Some(cur.add(last_offset(m)));
        }
    }

    if cur > start {
        let m = eq(_mm512_loadu_si512(start.cast()));
        if m != 0 {
            return Some(start.add(last_offset(m)));
        }
    }
    None
}

macro_rules! impl_avx512_searcher {
    (
        $name:ident,
        $iter_name:ident,
        [$($field:ident : $needle:ident),+],
        |$this:ident, $chunk:ident| $eq_expr:expr
        $(, count = $has_count:tt)?
    ) => {
        #[derive(Clone, Copy, Debug)]
        pub struct $name {
            $($field: __m512i,)+
        }

        impl $name {
            #[inline]
            pub fn new($($needle: u8),+) -> Option<$name> {
                if $name::is_available() {
                    unsafe { Some($name::new_unchecked($($needle),+)) }
                } else {
                    None
                }
            }

            #[target_feature(
                enable = "sse2",
                enable = "avx2",
                enable = "avx512f",
                enable = "avx512bw"
            )]
            #[inline]
            pub unsafe fn new_unchecked($($needle: u8),+) -> $name {
                $name {
                    $($field: _mm512_set1_epi8($needle as i8),)+
                }
            }

            #[inline]
            pub fn is_available() -> bool {
                is_available()
            }

            #[inline]
            pub fn find(&self, haystack: &[u8]) -> Option<usize> {
                unsafe {
                    generic::search_slice_with_raw(haystack, |s, e| {
                        self.find_raw(s, e)
                    })
                }
            }

            #[inline]
            pub fn rfind(&self, haystack: &[u8]) -> Option<usize> {
                unsafe {
                    generic::search_slice_with_raw(haystack, |s, e| {
                        self.rfind_raw(s, e)
                    })
                }
            }

            #[inline]
            pub unsafe fn find_raw(
                &$this,
                start: *const u8,
                end: *const u8,
            ) -> Option<*const u8> {
                find_raw_avx512(start, end, |$chunk| $eq_expr)
            }

            #[inline]
            pub unsafe fn rfind_raw(
                &$this,
                start: *const u8,
                end: *const u8,
            ) -> Option<*const u8> {
                rfind_raw_avx512(start, end, |$chunk| $eq_expr)
            }

            #[inline]
            pub fn iter<'a, 'h>(
                &'a self,
                haystack: &'h [u8],
            ) -> $iter_name<'a, 'h> {
                $iter_name { searcher: self, it: generic::Iter::new(haystack) }
            }
        }

        #[derive(Clone, Debug)]
        pub struct $iter_name<'a, 'h> {
            searcher: &'a $name,
            it: generic::Iter<'h>,
        }

        impl<'a, 'h> Iterator for $iter_name<'a, 'h> {
            type Item = usize;

            #[inline]
            fn next(&mut self) -> Option<usize> {
                unsafe { self.it.next(|s, e| self.searcher.find_raw(s, e)) }
            }

            $(
                impl_avx512_searcher!(@iter_count $has_count);
            )?

            #[inline]
            fn size_hint(&self) -> (usize, Option<usize>) {
                self.it.size_hint()
            }
        }

        impl<'a, 'h> DoubleEndedIterator for $iter_name<'a, 'h> {
            #[inline]
            fn next_back(&mut self) -> Option<usize> {
                unsafe {
                    self.it.next_back(|s, e| self.searcher.rfind_raw(s, e))
                }
            }
        }

        impl<'a, 'h> core::iter::FusedIterator for $iter_name<'a, 'h> {}
    };
    (@iter_count true) => {
        #[inline]
        fn count(self) -> usize {
            self.it.count(|s, e| unsafe { self.searcher.count_raw(s, e) })
        }
    };
}

impl_avx512_searcher!(
    One,
    OneIter,
    [v1: needle],
    |self, c| _mm512_cmpeq_epi8_mask(c, self.v1),
    count = true
);

impl One {
    #[inline]
    pub fn count(&self, haystack: &[u8]) -> usize {
        unsafe {
            let start = haystack.as_ptr();
            self.count_raw(start, start.add(haystack.len()))
        }
    }

    #[inline]
    pub unsafe fn count_raw(&self, start: *const u8, end: *const u8) -> usize {
        self.count_raw_avx512(start, end)
    }

    // `avx512bw` does not imply `popcnt`, without which `count_ones` compiles
    // to a long bit-twiddling sequence.
    #[target_feature(
        enable = "avx512f",
        enable = "avx512bw",
        enable = "popcnt"
    )]
    #[inline]
    unsafe fn count_raw_avx512(
        &self,
        start: *const u8,
        end: *const u8,
    ) -> usize {
        if start >= end {
            return 0;
        }
        let v1 = self.v1;
        let (mut cur, mut count) = (start, 0usize);

        while end.distance(cur) >= LOOP_BYTES {
            let m0 =
                _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(cur.cast()), v1);
            let m1 = _mm512_cmpeq_epi8_mask(
                _mm512_loadu_si512(cur.add(BYTES).cast()),
                v1,
            );
            let m2 = _mm512_cmpeq_epi8_mask(
                _mm512_loadu_si512(cur.add(2 * BYTES).cast()),
                v1,
            );
            let m3 = _mm512_cmpeq_epi8_mask(
                _mm512_loadu_si512(cur.add(3 * BYTES).cast()),
                v1,
            );
            count += (m0.count_ones()
                + m1.count_ones()
                + m2.count_ones()
                + m3.count_ones()) as usize;
            cur = cur.add(LOOP_BYTES);
        }

        while end.distance(cur) >= BYTES {
            let m = _mm512_cmpeq_epi8_mask(_mm512_loadu_si512(cur.cast()), v1);
            count += m.count_ones() as usize;
            cur = cur.add(BYTES);
        }

        let rem = end.distance(cur);
        if rem > 0 {
            let k = u64::MAX >> (BYTES - rem);
            let m = _mm512_cmpeq_epi8_mask(
                _mm512_maskz_loadu_epi8(k, cur.cast()),
                v1,
            ) & k;
            count += m.count_ones() as usize;
        }
        count
    }
}

impl_avx512_searcher!(
    Two,
    TwoIter,
    [v1: needle1, v2: needle2],
    |self, c| _mm512_cmpeq_epi8_mask(c, self.v1)
        | _mm512_cmpeq_epi8_mask(c, self.v2)
);

impl_avx512_searcher!(
    Three,
    ThreeIter,
    [v1: needle1, v2: needle2, v3: needle3],
    |self, c| _mm512_cmpeq_epi8_mask(c, self.v1)
        | _mm512_cmpeq_epi8_mask(c, self.v2)
        | _mm512_cmpeq_epi8_mask(c, self.v3)
);
