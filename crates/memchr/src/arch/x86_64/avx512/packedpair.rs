/*!
A native 512-bit AVX-512 (`avx512f` + `avx512bw`) implementation of the "packed pair" SIMD algorithm.

Uses hardware `k`-mask predicates (`vpcmpeqb` + `kandq` -> `u64`) directly on
2x64-byte unrolled vectors for both `find` and `find_prefilter`, falling back
seamlessly to AVX2/SSE2 on haystacks shorter than `max_index + 64`.
*/

use core::arch::x86_64::{
    __m512i, _mm512_cmpeq_epi8_mask, _mm512_loadu_si512, _mm512_set1_epi8,
};

use crate::{
    arch::{
        all::{is_equal_raw, packedpair::Pair},
        x86_64::{
            avx2::packedpair as avx2,
            avx512::memchr::is_available,
            memchr::{max_simd_tier, TIER_AVX512},
        },
    },
    ext::Pointer,
};

const BYTES: usize = 64;

/// A "packed pair" finder that uses 512-bit AVX-512 vector operations.
#[derive(Clone, Copy, Debug)]
pub struct Finder {
    avx2: avx2::Finder,
    pair: Pair,
    v1: __m512i,
    v2: __m512i,
    min_haystack_len_avx512: usize,
}

impl Finder {
    #[inline]
    pub fn new(needle: &[u8]) -> Option<Finder> {
        Finder::with_pair(needle, Pair::new(needle)?)
    }

    #[inline]
    pub fn with_pair(needle: &[u8], pair: Pair) -> Option<Finder> {
        if Finder::is_available() {
            unsafe { Some(Finder::with_pair_impl(needle, pair)) }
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
    unsafe fn with_pair_impl(needle: &[u8], pair: Pair) -> Finder {
        let avx2 = avx2::Finder::with_pair(needle, pair)
            .expect("AVX2 must be available when AVX-512 is available");
        let max_index = pair.index1().max(pair.index2());
        let min_haystack_len_avx512 =
            core::cmp::max(needle.len(), usize::from(max_index) + BYTES);
        let v1 = _mm512_set1_epi8(needle[usize::from(pair.index1())] as i8);
        let v2 = _mm512_set1_epi8(needle[usize::from(pair.index2())] as i8);
        Finder { avx2, pair, v1, v2, min_haystack_len_avx512 }
    }

    /// True when the CPU supports AVX-512 F+BW and `ZRG_SIMD_TIER` does not
    /// cap dispatch below it.
    #[inline]
    pub fn is_available() -> bool {
        is_available() && max_simd_tier() >= TIER_AVX512
    }

    #[inline]
    pub fn find(&self, haystack: &[u8], needle: &[u8]) -> Option<usize> {
        unsafe { self.find_impl(haystack, needle) }
    }

    #[inline]
    pub fn find_prefilter(&self, haystack: &[u8]) -> Option<usize> {
        unsafe { self.find_prefilter_impl(haystack) }
    }

    #[target_feature(
        enable = "sse2",
        enable = "avx2",
        enable = "avx512f",
        enable = "avx512bw"
    )]
    #[inline]
    unsafe fn search_avx512(
        &self,
        haystack: &[u8],
        mut on_mask: impl FnMut(*const u8, *const u8, u64) -> Option<usize>,
    ) -> Option<usize> {
        let start = haystack.as_ptr();
        let end = start.add(haystack.len());
        let max = end.sub(self.min_haystack_len_avx512);
        let mut cur = start;

        if haystack.len() >= self.min_haystack_len_avx512 + BYTES {
            let max2 = max.sub(BYTES);
            while cur <= max2 {
                if let Some(off) = self.chunk_hits(cur, end, !0, &mut on_mask)
                {
                    return Some(cur.distance(start) + off);
                }
                let cur2 = cur.add(BYTES);
                if let Some(off) = self.chunk_hits(cur2, end, !0, &mut on_mask)
                {
                    return Some(cur2.distance(start) + off);
                }
                cur = cur.add(2 * BYTES);
            }
        }
        while cur <= max {
            if let Some(off) = self.chunk_hits(cur, end, !0, &mut on_mask) {
                return Some(cur.distance(start) + off);
            }
            cur = cur.add(BYTES);
        }
        let overlap = cur.distance(max);
        if overlap < BYTES {
            debug_assert!(overlap > 0);
            if let Some(off) =
                self.chunk_hits(max, end, u64::MAX << overlap, &mut on_mask)
            {
                return Some(max.distance(start) + off);
            }
        }
        None
    }

    #[inline(always)]
    unsafe fn chunk_hits(
        &self,
        cur: *const u8,
        end: *const u8,
        mask: u64,
        on_mask: &mut impl FnMut(*const u8, *const u8, u64) -> Option<usize>,
    ) -> Option<usize> {
        let c1 = _mm512_loadu_si512(
            cur.add(usize::from(self.pair.index1())).cast(),
        );
        let c2 = _mm512_loadu_si512(
            cur.add(usize::from(self.pair.index2())).cast(),
        );
        let m = _mm512_cmpeq_epi8_mask(c1, self.v1)
            & _mm512_cmpeq_epi8_mask(c2, self.v2)
            & mask;
        if m == 0 {
            None
        } else {
            on_mask(cur, end, m)
        }
    }

    #[target_feature(
        enable = "sse2",
        enable = "avx2",
        enable = "avx512f",
        enable = "avx512bw"
    )]
    #[inline]
    unsafe fn find_impl(
        &self,
        haystack: &[u8],
        needle: &[u8],
    ) -> Option<usize> {
        if haystack.len() < self.min_haystack_len_avx512 {
            return self.avx2.find(haystack, needle);
        }
        self.search_avx512(haystack, |cur, end, mut m| {
            while m != 0 {
                let chunki = m.trailing_zeros() as usize;
                let cand = cur.add(chunki);
                if end.distance(cand) < needle.len() {
                    return None;
                }
                if is_equal_raw(cand, needle.as_ptr(), needle.len()) {
                    return Some(chunki);
                }
                m &= m - 1;
            }
            None
        })
    }

    #[target_feature(
        enable = "sse2",
        enable = "avx2",
        enable = "avx512f",
        enable = "avx512bw"
    )]
    #[inline]
    unsafe fn find_prefilter_impl(&self, haystack: &[u8]) -> Option<usize> {
        if haystack.len() < self.min_haystack_len_avx512 {
            return self.avx2.find_prefilter(haystack);
        }
        self.search_avx512(haystack, |_, _, m| {
            Some(m.trailing_zeros() as usize)
        })
    }

    #[inline]
    pub fn pair(&self) -> &Pair {
        &self.pair
    }

    #[inline]
    pub fn min_haystack_len(&self) -> usize {
        self.avx2.min_haystack_len()
    }
}
