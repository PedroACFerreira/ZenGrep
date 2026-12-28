//! In-place ASCII lowercasing with runtime CPU dispatch.
//!
//! Every tier does exactly what [`<[u8]>::make_ascii_lowercase`] does. `ZRG_SIMD_TIER` (`avx512`,
//! `avx2`, `sse2`, `neon`, `scalar`) picks a tier; one this CPU lacks means automatic choice.

use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tier {
    #[cfg(target_arch = "x86_64")]
    Avx512,
    #[cfg(target_arch = "x86_64")]
    Avx2,
    #[cfg(target_arch = "x86_64")]
    Sse2,
    #[cfg(target_arch = "aarch64")]
    Neon,
    Scalar,
}

fn detect_tier(wanted: &str) -> Tier {
    let wants = |name: &str| wanted.trim().eq_ignore_ascii_case(name);
    if wants("scalar") {
        return Tier::Scalar;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let has_avx2 = std::is_x86_feature_detected!("avx2");
        if wants("sse2") {
            Tier::Sse2
        } else if wants("avx2") && has_avx2 {
            Tier::Avx2
        } else if std::is_x86_feature_detected!("avx512f")
            && std::is_x86_feature_detected!("avx512bw")
        {
            Tier::Avx512
        } else if has_avx2 {
            Tier::Avx2
        } else {
            Tier::Sse2
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        Tier::Neon
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Tier::Scalar
    }
}

#[inline]
pub(super) fn ascii_lowercase_in_place(buf: &mut [u8]) {
    static TIER: OnceLock<Tier> = OnceLock::new();
    let tier = *TIER.get_or_init(|| {
        detect_tier(&std::env::var("ZRG_SIMD_TIER").unwrap_or_default())
    });
    // SAFETY: `detect_tier` only returns tiers this CPU supports.
    unsafe { lower_with(tier, buf) }
}

/// # Safety
///
/// The CPU must support `tier`.
#[inline]
unsafe fn lower_with(tier: Tier, buf: &mut [u8]) {
    match tier {
        #[cfg(target_arch = "x86_64")]
        Tier::Avx512 => unsafe { lower_avx512(buf) },
        #[cfg(target_arch = "x86_64")]
        Tier::Avx2 => unsafe { lower_avx2(buf) },
        #[cfg(target_arch = "x86_64")]
        Tier::Sse2 => unsafe { lower_sse2(buf) },
        #[cfg(target_arch = "aarch64")]
        Tier::Neon => unsafe { lower_neon(buf) },
        Tier::Scalar => buf.make_ascii_lowercase(),
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe fn lower_avx512(buf: &mut [u8]) {
    use core::arch::x86_64::{
        _mm512_add_epi8, _mm512_cmplt_epu8_mask, _mm512_loadu_si512,
        _mm512_mask_add_epi8, _mm512_mask_storeu_epi8,
        _mm512_maskz_loadu_epi8, _mm512_set1_epi8, _mm512_storeu_si512,
    };
    let sub_a = _mm512_set1_epi8((0u8.wrapping_sub(b'A')) as i8);
    let span_26 = _mm512_set1_epi8(26);
    let bit_20 = _mm512_set1_epi8(0x20);
    macro_rules! lower {
        ($v:expr) => {{
            let v = $v;
            let is_upper =
                _mm512_cmplt_epu8_mask(_mm512_add_epi8(v, sub_a), span_26);
            _mm512_mask_add_epi8(v, is_upper, v, bit_20)
        }};
    }
    let (ptr, len, mut off) = (buf.as_mut_ptr(), buf.len(), 0usize);
    while off + 256 <= len {
        let p = ptr.add(off);
        let v0 = _mm512_loadu_si512(p.cast());
        let v1 = _mm512_loadu_si512(p.add(64).cast());
        let v2 = _mm512_loadu_si512(p.add(128).cast());
        let v3 = _mm512_loadu_si512(p.add(192).cast());
        _mm512_storeu_si512(p.cast(), lower!(v0));
        _mm512_storeu_si512(p.add(64).cast(), lower!(v1));
        _mm512_storeu_si512(p.add(128).cast(), lower!(v2));
        _mm512_storeu_si512(p.add(192).cast(), lower!(v3));
        off += 256;
    }
    while off + 64 <= len {
        let p = ptr.add(off);
        _mm512_storeu_si512(p.cast(), lower!(_mm512_loadu_si512(p.cast())));
        off += 64;
    }
    let rem = len - off;
    if rem != 0 {
        let k: u64 = (1u64 << rem) - 1;
        let p = ptr.add(off).cast();
        let v = _mm512_maskz_loadu_epi8(k, p);
        _mm512_mask_storeu_epi8(p, k, lower!(v));
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe fn lower_avx2(buf: &mut [u8]) {
    use core::arch::x86_64::{
        _mm256_and_si256, _mm256_cmpgt_epi8, _mm256_loadu_si256,
        _mm256_or_si256, _mm256_set1_epi8, _mm256_storeu_si256,
        _mm256_sub_epi8,
    };
    // Moves `A..=Z` to the bottom of the signed range, where one signed compare selects it.
    let shift = _mm256_set1_epi8(b'A'.wrapping_sub(128) as i8);
    let limit = _mm256_set1_epi8(-128 + 26);
    let bit_20 = _mm256_set1_epi8(0x20);
    macro_rules! lower {
        ($v:expr) => {{
            let v = $v;
            let is_upper = _mm256_cmpgt_epi8(limit, _mm256_sub_epi8(v, shift));
            _mm256_or_si256(v, _mm256_and_si256(is_upper, bit_20))
        }};
    }
    let (ptr, len, mut off) = (buf.as_mut_ptr(), buf.len(), 0usize);
    while off + 128 <= len {
        let p = ptr.add(off);
        let v0 = _mm256_loadu_si256(p.cast());
        let v1 = _mm256_loadu_si256(p.add(32).cast());
        let v2 = _mm256_loadu_si256(p.add(64).cast());
        let v3 = _mm256_loadu_si256(p.add(96).cast());
        _mm256_storeu_si256(p.cast(), lower!(v0));
        _mm256_storeu_si256(p.add(32).cast(), lower!(v1));
        _mm256_storeu_si256(p.add(64).cast(), lower!(v2));
        _mm256_storeu_si256(p.add(96).cast(), lower!(v3));
        off += 128;
    }
    while off + 32 <= len {
        let p = ptr.add(off);
        _mm256_storeu_si256(p.cast(), lower!(_mm256_loadu_si256(p.cast())));
        off += 32;
    }
    lower_sse2(&mut buf[off..]);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe fn lower_sse2(buf: &mut [u8]) {
    use core::arch::x86_64::{
        _mm_and_si128, _mm_cmplt_epi8, _mm_loadu_si128, _mm_or_si128,
        _mm_set1_epi8, _mm_storeu_si128, _mm_sub_epi8,
    };
    // Same signed-range trick as `lower_avx2`: SSE2 has no unsigned byte compare.
    let shift = _mm_set1_epi8(b'A'.wrapping_sub(128) as i8);
    let limit = _mm_set1_epi8(-128 + 26);
    let bit_20 = _mm_set1_epi8(0x20);
    macro_rules! lower {
        ($v:expr) => {{
            let v = $v;
            let is_upper = _mm_cmplt_epi8(_mm_sub_epi8(v, shift), limit);
            _mm_or_si128(v, _mm_and_si128(is_upper, bit_20))
        }};
    }
    let (ptr, len, mut off) = (buf.as_mut_ptr(), buf.len(), 0usize);
    while off + 64 <= len {
        let p = ptr.add(off);
        let v0 = _mm_loadu_si128(p.cast());
        let v1 = _mm_loadu_si128(p.add(16).cast());
        let v2 = _mm_loadu_si128(p.add(32).cast());
        let v3 = _mm_loadu_si128(p.add(48).cast());
        _mm_storeu_si128(p.cast(), lower!(v0));
        _mm_storeu_si128(p.add(16).cast(), lower!(v1));
        _mm_storeu_si128(p.add(32).cast(), lower!(v2));
        _mm_storeu_si128(p.add(48).cast(), lower!(v3));
        off += 64;
    }
    while off + 16 <= len {
        let p = ptr.add(off);
        _mm_storeu_si128(p.cast(), lower!(_mm_loadu_si128(p.cast())));
        off += 16;
    }
    buf[off..].make_ascii_lowercase();
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe fn lower_neon(buf: &mut [u8]) {
    use core::arch::aarch64::{
        vandq_u8, vcleq_u8, vdupq_n_u8, vld1q_u8, vorrq_u8, vst1q_u8, vsubq_u8,
    };
    let (first, span) = (vdupq_n_u8(b'A'), vdupq_n_u8(25));
    let bit_20 = vdupq_n_u8(0x20);
    macro_rules! lower {
        ($v:expr) => {{
            let v = $v;
            let is_upper = vcleq_u8(vsubq_u8(v, first), span);
            vorrq_u8(v, vandq_u8(is_upper, bit_20))
        }};
    }
    let (ptr, len, mut off) = (buf.as_mut_ptr(), buf.len(), 0usize);
    while off + 64 <= len {
        let p = ptr.add(off);
        let v0 = vld1q_u8(p);
        let v1 = vld1q_u8(p.add(16));
        let v2 = vld1q_u8(p.add(32));
        let v3 = vld1q_u8(p.add(48));
        vst1q_u8(p, lower!(v0));
        vst1q_u8(p.add(16), lower!(v1));
        vst1q_u8(p.add(32), lower!(v2));
        vst1q_u8(p.add(48), lower!(v3));
        off += 64;
    }
    while off + 16 <= len {
        let p = ptr.add(off);
        vst1q_u8(p, lower!(vld1q_u8(p)));
        off += 16;
    }
    buf[off..].make_ascii_lowercase();
}

#[cfg(test)]
mod tests {
    use super::{Tier, ascii_lowercase_in_place, detect_tier, lower_with};

    #[test]
    fn every_tier_matches_make_ascii_lowercase() {
        assert_eq!(detect_tier("scalar"), Tier::Scalar);
        #[cfg(target_arch = "x86_64")]
        assert_eq!(detect_tier(" SSE2 "), Tier::Sse2);
        let tiers = ["auto", "avx512", "avx2", "sse2", "neon", "scalar"]
            .map(detect_tier);

        // Each byte value `0x00..=0xFF` meets each vector lane and each tail position.
        let all: Vec<u8> = (0..1024u32).map(|i| i as u8).collect();
        for len in 0..=513usize {
            for start in (0..256).step_by(if len < 256 { 1 } else { 17 }) {
                let src = &all[start..start + len];
                let mut want = src.to_vec();
                want.make_ascii_lowercase();
                for tier in tiers {
                    // Guard bytes on both sides catch writes outside the slice.
                    let mut got = vec![b'G'; len + 2];
                    got[1..=len].copy_from_slice(src);
                    // SAFETY: `detect_tier` only returns supported tiers.
                    unsafe { lower_with(tier, &mut got[1..=len]) };
                    assert_eq!(
                        &got[1..=len],
                        want,
                        "{tier:?} len {len} start {start}"
                    );
                    assert_eq!((got[0], got[len + 1]), (b'G', b'G'));
                }
                let mut got = src.to_vec();
                ascii_lowercase_in_place(&mut got);
                assert_eq!(got, want);
            }
        }
    }
}
