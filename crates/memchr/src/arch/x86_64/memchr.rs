/*!
Wrapper routines for `memchr` and friends.

Dispatches once per process to AVX-512, AVX2, SSE2, or portable fallback via
an `AtomicPtr` function pointer.
*/

#[cfg(feature = "std")]
pub(crate) const TIER_SSE2: u8 = 1;
pub(crate) const TIER_AVX2: u8 = 2;
pub(crate) const TIER_AVX512: u8 = 3;

/// Highest vector tier allowed by `ZRG_SIMD_TIER` (the knob that also governs
/// ZenGrep's regex prefilters): `scalar`/`sse2` cap dispatch at SSE2, `avx2`
/// at AVX2, and anything else leaves runtime detection uncapped.
pub(crate) fn max_simd_tier() -> u8 {
    use core::sync::atomic::{AtomicU8, Ordering};

    static TIER: AtomicU8 = AtomicU8::new(0);
    let cached = TIER.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    #[cfg(feature = "std")]
    let tier = match std::env::var("ZRG_SIMD_TIER").as_deref().map(str::trim) {
        Ok(t) if t.eq_ignore_ascii_case("scalar") => TIER_SSE2,
        Ok(t) if t.eq_ignore_ascii_case("sse2") => TIER_SSE2,
        Ok(t) if t.eq_ignore_ascii_case("avx2") => TIER_AVX2,
        _ => TIER_AVX512,
    };
    #[cfg(not(feature = "std"))]
    let tier = TIER_AVX512;
    TIER.store(tier, Ordering::Relaxed);
    tier
}

macro_rules! unsafe_ifunc {
    (
        $memchrty:ident,
        $memchrfind:ident,
        $fnty:ty,
        $retty:ty,
        $hay_start:ident,
        $hay_end:ident,
        $($needle:ident),+
    ) => {{
        #![allow(unused_unsafe)]

        use core::sync::atomic::{AtomicPtr, Ordering};

        type Fn = *mut ();
        type RealFn = $fnty;
        static FN: AtomicPtr<()> = AtomicPtr::new(detect as Fn);

        #[cfg(target_feature = "sse2")]
        #[target_feature(
            enable = "sse2",
            enable = "avx2",
            enable = "avx512f",
            enable = "avx512bw"
        )]
        unsafe fn find_avx512(
            $($needle: u8),+,
            $hay_start: *const u8,
            $hay_end: *const u8,
        ) -> $retty {
            use crate::arch::x86_64::avx512::memchr::$memchrty;
            $memchrty::new_unchecked($($needle),+)
                .$memchrfind($hay_start, $hay_end)
        }

        #[cfg(target_feature = "sse2")]
        #[target_feature(enable = "sse2", enable = "avx2")]
        unsafe fn find_avx2(
            $($needle: u8),+,
            $hay_start: *const u8,
            $hay_end: *const u8,
        ) -> $retty {
            use crate::arch::x86_64::avx2::memchr::$memchrty;
            $memchrty::new_unchecked($($needle),+)
                .$memchrfind($hay_start, $hay_end)
        }

        #[cfg(target_feature = "sse2")]
        #[target_feature(enable = "sse2")]
        unsafe fn find_sse2(
            $($needle: u8),+,
            $hay_start: *const u8,
            $hay_end: *const u8,
        ) -> $retty {
            use crate::arch::x86_64::sse2::memchr::$memchrty;
            $memchrty::new_unchecked($($needle),+)
                .$memchrfind($hay_start, $hay_end)
        }

        unsafe fn find_fallback(
            $($needle: u8),+,
            $hay_start: *const u8,
            $hay_end: *const u8,
        ) -> $retty {
            use crate::arch::all::memchr::$memchrty;
            $memchrty::new($($needle),+).$memchrfind($hay_start, $hay_end)
        }

        unsafe fn detect(
            $($needle: u8),+,
            $hay_start: *const u8,
            $hay_end: *const u8,
        ) -> $retty {
            let fun = {
                #[cfg(not(target_feature = "sse2"))]
                {
                    debug!(
                        "no sse2 feature available, using fallback for {}",
                        stringify!($memchrty),
                    );
                    find_fallback as RealFn
                }
                #[cfg(target_feature = "sse2")]
                {
                    use crate::arch::x86_64::{
                        avx2, avx512, sse2,
                        memchr::{max_simd_tier, TIER_AVX2, TIER_AVX512},
                    };
                    let tier = max_simd_tier();
                    if tier >= TIER_AVX512
                        && avx512::memchr::$memchrty::is_available()
                    {
                        debug!("chose AVX-512 for {}", stringify!($memchrty));
                        find_avx512 as RealFn
                    } else if tier >= TIER_AVX2
                        && avx2::memchr::$memchrty::is_available()
                    {
                        debug!("chose AVX2 for {}", stringify!($memchrty));
                        find_avx2 as RealFn
                    } else if sse2::memchr::$memchrty::is_available() {
                        debug!("chose SSE2 for {}", stringify!($memchrty));
                        find_sse2 as RealFn
                    } else {
                        debug!("chose fallback for {}", stringify!($memchrty));
                        find_fallback as RealFn
                    }
                }
            };
            FN.store(fun as Fn, Ordering::Relaxed);
            fun($($needle),+, $hay_start, $hay_end)
        }

        unsafe {
            let fun = FN.load(Ordering::Relaxed);
            core::mem::transmute::<Fn, RealFn>(fun)(
                $($needle),+,
                $hay_start,
                $hay_end,
            )
        }
    }};
}

macro_rules! define_raw_dispatch {
    ($fn_name:ident, $ty:ident, $method:ident, $ret:ty, $($n:ident : $nty:ty),+) => {
        #[inline(always)]
        pub(crate) unsafe fn $fn_name(
            $($n: $nty),+,
            start: *const u8,
            end: *const u8,
        ) -> $ret {
            unsafe_ifunc!(
                $ty,
                $method,
                unsafe fn($($nty),+, *const u8, *const u8) -> $ret,
                $ret,
                start,
                end,
                $($n),+
            )
        }
    };
}

define_raw_dispatch!(memchr_raw, One, find_raw, Option<*const u8>, n1: u8);
define_raw_dispatch!(memrchr_raw, One, rfind_raw, Option<*const u8>, n1: u8);
define_raw_dispatch!(memchr2_raw, Two, find_raw, Option<*const u8>, n1: u8, n2: u8);
define_raw_dispatch!(memrchr2_raw, Two, rfind_raw, Option<*const u8>, n1: u8, n2: u8);
define_raw_dispatch!(memchr3_raw, Three, find_raw, Option<*const u8>, n1: u8, n2: u8, n3: u8);
define_raw_dispatch!(memrchr3_raw, Three, rfind_raw, Option<*const u8>, n1: u8, n2: u8, n3: u8);
define_raw_dispatch!(count_raw, One, count_raw, usize, n1: u8);
