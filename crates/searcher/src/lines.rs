/*!
A collection of routines for performing operations on lines.
*/

use {
    bstr::ByteSlice,
    grep_matcher::{LineTerminator, Match},
};

/// An iterator over lines in a particular slice of bytes.
///
/// Line terminators are considered part of the line they terminate. All lines
/// yielded by the iterator are guaranteed to be non-empty.
///
/// `'b` refers to the lifetime of the underlying bytes.
#[derive(Debug)]
pub struct LineIter<'b> {
    bytes: &'b [u8],
    stepper: LineStep,
}

impl<'b> LineIter<'b> {
    /// Create a new line iterator that yields lines in the given bytes that
    /// are terminated by `line_term`.
    pub fn new(line_term: u8, bytes: &'b [u8]) -> LineIter<'b> {
        let stepper = LineStep::new(line_term, 0, bytes.len());
        LineIter { bytes, stepper }
    }
}

impl<'b> Iterator for LineIter<'b> {
    type Item = &'b [u8];

    fn next(&mut self) -> Option<&'b [u8]> {
        self.stepper.next_match(self.bytes).map(|m| &self.bytes[m])
    }
}

/// An explicit iterator over lines in a particular slice of bytes.
///
/// This iterator avoids borrowing the bytes themselves, and instead requires
/// callers to explicitly provide the bytes when moving through the iterator.
/// While not idiomatic, this provides a simple way of iterating over lines
/// that doesn't require borrowing the slice itself, which can be convenient.
///
/// Line terminators are considered part of the line they terminate. All lines
/// yielded by the iterator are guaranteed to be non-empty.
#[derive(Debug)]
pub struct LineStep {
    line_term: u8,
    pos: usize,
    end: usize,
}

impl LineStep {
    /// Create a new line iterator over the given range of bytes using the
    /// given line terminator.
    ///
    /// Callers should provide the actual bytes for each call to `next`. The
    /// same slice must be provided to each call.
    ///
    /// This panics if `start` is not less than or equal to `end`.
    pub fn new(line_term: u8, start: usize, end: usize) -> LineStep {
        LineStep { line_term, pos: start, end }
    }

    /// Return the start and end position of the next line in the given bytes.
    ///
    /// The caller must past exactly the same slice of bytes for each call to
    /// `next`.
    ///
    /// The range returned includes the line terminator. Ranges are always
    /// non-empty.
    pub fn next(&mut self, bytes: &[u8]) -> Option<(usize, usize)> {
        self.next_impl(bytes)
    }

    /// Set the position of this iterator to the byte offset `pos`.
    ///
    /// This is equivalent to `LineStep::new(line_term, pos, end)`, using
    /// the original `line_term` and `end`.
    ///
    /// If `pos` is inside a line, the next line reported starts at `pos`
    /// and omits the preceding bytes.
    ///
    /// Moving backward causes lines to be reported again.
    /// Setting `pos` to `end` stops iteration.
    ///
    /// This panics if `pos` exceeds the `end` given to `LineStep::new`,
    /// even if the bytes given to `next` extend beyond `end`.
    pub fn advance_to(&mut self, pos: usize) {
        assert!(pos <= self.end, "{} is not <= {}", pos, self.end);
        self.pos = pos;
    }

    /// Like next, but returns a `Match` instead of a tuple.
    #[inline(always)]
    pub(crate) fn next_match(&mut self, bytes: &[u8]) -> Option<Match> {
        self.next_impl(bytes).map(|(s, e)| Match::new(s, e))
    }

    #[inline(always)]
    fn next_impl(&mut self, bytes: &[u8]) -> Option<(usize, usize)> {
        let bytes = &bytes[..self.end];
        if self.pos >= bytes.len() {
            return None;
        }
        let end = bytes[self.pos..]
            .find_byte(self.line_term)
            .map_or(bytes.len(), |i| self.pos + i + 1);
        let m = (self.pos, end);
        self.pos = end;
        Some(m)
    }
}

/// Count the number of occurrences of `line_term` in `bytes` using branchless
/// SIMD byte-equality accumulation (AVX-512, AVX2, or NEON, honoring `ZRG_SIMD_TIER`).
#[inline]
pub(crate) fn count(bytes: &[u8], line_term: u8) -> u64 {
    match scan_tier() {
        #[cfg(target_arch = "x86_64")]
        ScanTier::Avx512 => unsafe { count_byte_avx512(bytes, line_term) },
        #[cfg(target_arch = "x86_64")]
        ScanTier::Avx2 => unsafe { count_byte_avx2(bytes, line_term) },
        #[cfg(target_arch = "aarch64")]
        ScanTier::Neon => unsafe { count_byte_neon(bytes, line_term) },
        ScanTier::Scalar => count_byte_scalar(bytes, line_term),
    }
}

#[inline]
fn count_byte_scalar(bytes: &[u8], needle: u8) -> u64 {
    bytes.iter().fold(0u64, |acc, &b| acc + u64::from(b == needle))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512bw")]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe fn count_byte_avx512(slice: &[u8], needle: u8) -> u64 {
    use core::arch::x86_64::{
        _mm512_cmpeq_epi8_mask, _mm512_loadu_si512, _mm512_maskz_loadu_epi8,
        _mm512_set1_epi8,
    };
    let nl = _mm512_set1_epi8(needle as i8);
    let (ptr, len) = (slice.as_ptr(), slice.len());
    let (mut off, mut count) = (0usize, 0u64);
    while off + 256 <= len {
        let v0 = _mm512_loadu_si512(ptr.add(off).cast());
        let v1 = _mm512_loadu_si512(ptr.add(off + 64).cast());
        let v2 = _mm512_loadu_si512(ptr.add(off + 128).cast());
        let v3 = _mm512_loadu_si512(ptr.add(off + 192).cast());
        count += (_mm512_cmpeq_epi8_mask(v0, nl).count_ones()
            + _mm512_cmpeq_epi8_mask(v1, nl).count_ones()
            + _mm512_cmpeq_epi8_mask(v2, nl).count_ones()
            + _mm512_cmpeq_epi8_mask(v3, nl).count_ones())
            as u64;
        off += 256;
    }
    while off + 64 <= len {
        let v = _mm512_loadu_si512(ptr.add(off).cast());
        count += _mm512_cmpeq_epi8_mask(v, nl).count_ones() as u64;
        off += 64;
    }
    let rem = len - off;
    if rem > 0 {
        let tail_mask = u64::MAX >> (64 - rem);
        let v = _mm512_maskz_loadu_epi8(tail_mask, ptr.add(off).cast());
        count +=
            (_mm512_cmpeq_epi8_mask(v, nl) & tail_mask).count_ones() as u64;
    }
    count
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe fn count_byte_avx2(slice: &[u8], needle: u8) -> u64 {
    use core::arch::x86_64::{
        _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8,
        _mm256_set1_epi8,
    };
    let nl = _mm256_set1_epi8(needle as i8);
    let (ptr, len) = (slice.as_ptr(), slice.len());
    let (mut off, mut count) = (0usize, 0u64);
    while off + 128 <= len {
        let v0 = _mm256_loadu_si256(ptr.add(off).cast());
        let v1 = _mm256_loadu_si256(ptr.add(off + 32).cast());
        let v2 = _mm256_loadu_si256(ptr.add(off + 64).cast());
        let v3 = _mm256_loadu_si256(ptr.add(off + 96).cast());
        count += ((_mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, nl)) as u32)
            .count_ones()
            + (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, nl)) as u32)
                .count_ones()
            + (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v2, nl)) as u32)
                .count_ones()
            + (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v3, nl)) as u32)
                .count_ones()) as u64;
        off += 128;
    }
    while off + 32 <= len {
        let v = _mm256_loadu_si256(ptr.add(off).cast());
        count += (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, nl)) as u32)
            .count_ones() as u64;
        off += 32;
    }
    count + count_byte_scalar(&slice[off..], needle)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe fn count_byte_neon(slice: &[u8], needle: u8) -> u64 {
    use core::arch::aarch64::{
        vaddvq_u8, vandq_u8, vceqq_u8, vdupq_n_u8, vld1q_u8,
    };
    let (nl, one) = (vdupq_n_u8(needle), vdupq_n_u8(1));
    let (ptr, len) = (slice.as_ptr(), slice.len());
    let (mut off, mut count) = (0usize, 0u64);
    while off + 64 <= len {
        let (v0, v1, v2, v3) = (
            vld1q_u8(ptr.add(off)),
            vld1q_u8(ptr.add(off + 16)),
            vld1q_u8(ptr.add(off + 32)),
            vld1q_u8(ptr.add(off + 48)),
        );
        count += vaddvq_u8(vandq_u8(vceqq_u8(v0, nl), one)) as u64
            + vaddvq_u8(vandq_u8(vceqq_u8(v1, nl), one)) as u64
            + vaddvq_u8(vandq_u8(vceqq_u8(v2, nl), one)) as u64
            + vaddvq_u8(vandq_u8(vceqq_u8(v3, nl), one)) as u64;
        off += 64;
    }
    count + count_byte_scalar(&slice[off..], needle)
}

/// Scans `slice` for NUL bytes (`0x00`) and/or counts `b'\n'` line feeds in a
/// single SIMD pass (AVX-512, AVX2, or NEON, capped by `ZRG_SIMD_TIER`).
///
/// When `check_nul` is true and a NUL byte is encountered, returns `(true, 0)`
/// immediately without scanning the remainder of `slice`.
#[inline]
pub fn scan_nul_and_count_lf(
    slice: &[u8],
    check_nul: bool,
    count_lf: bool,
) -> (bool, u64) {
    match (check_nul, count_lf) {
        (false, false) => (false, 0),
        (true, false) => (memchr::memchr(0, slice).is_some(), 0),
        (false, true) => (false, count(slice, b'\n')),
        (true, true) => match scan_tier() {
            #[cfg(target_arch = "x86_64")]
            ScanTier::Avx512 => unsafe { scan_lf_and_nul_avx512(slice) },
            #[cfg(target_arch = "x86_64")]
            ScanTier::Avx2 => unsafe { scan_lf_and_nul_avx2(slice) },
            #[cfg(target_arch = "aarch64")]
            ScanTier::Neon => unsafe { scan_lf_and_nul_neon(slice) },
            ScanTier::Scalar => scan_lf_and_nul_scalar(slice),
        },
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanTier {
    #[cfg(target_arch = "x86_64")]
    Avx512,
    #[cfg(target_arch = "x86_64")]
    Avx2,
    #[cfg(target_arch = "aarch64")]
    Neon,
    Scalar,
}

#[inline]
fn scan_tier() -> ScanTier {
    static TIER: std::sync::OnceLock<ScanTier> = std::sync::OnceLock::new();
    *TIER.get_or_init(|| {
        if let Some(ov) = std::env::var_os("ZRG_SIMD_TIER") {
            let s = ov.to_string_lossy();
            let t = s.trim();
            if t.eq_ignore_ascii_case("scalar")
                || t.eq_ignore_ascii_case("sse2")
            {
                return ScanTier::Scalar;
            }
            #[cfg(target_arch = "x86_64")]
            if t.eq_ignore_ascii_case("avx2")
                && std::is_x86_feature_detected!("avx2")
            {
                return ScanTier::Avx2;
            }
            #[cfg(target_arch = "x86_64")]
            if (t.eq_ignore_ascii_case("avx512")
                || t.eq_ignore_ascii_case("avx-512"))
                && std::is_x86_feature_detected!("avx512bw")
            {
                return ScanTier::Avx512;
            }
            #[cfg(target_arch = "aarch64")]
            if t.eq_ignore_ascii_case("neon") {
                return ScanTier::Neon;
            }
        }
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("avx512bw") {
                return ScanTier::Avx512;
            }
            if std::is_x86_feature_detected!("avx2") {
                return ScanTier::Avx2;
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            return ScanTier::Neon;
        }
        #[cfg(not(target_arch = "aarch64"))]
        ScanTier::Scalar
    })
}

#[inline]
fn scan_lf_and_nul_scalar(slice: &[u8]) -> (bool, u64) {
    let mut lf = 0u64;
    for &b in slice {
        if b == 0 {
            return (true, 0);
        }
        lf += u64::from(b == b'\n');
    }
    (false, lf)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512bw")]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe fn scan_lf_and_nul_avx512(slice: &[u8]) -> (bool, u64) {
    use core::arch::x86_64::{
        _mm512_cmpeq_epi8_mask, _mm512_loadu_si512, _mm512_maskz_loadu_epi8,
        _mm512_set1_epi8, _mm512_setzero_si512,
    };
    let zero = _mm512_setzero_si512();
    let nl = _mm512_set1_epi8(b'\n' as i8);
    let (ptr, len) = (slice.as_ptr(), slice.len());
    let (mut off, mut count) = (0usize, 0u64);

    while off + 256 <= len {
        let v0 = _mm512_loadu_si512(ptr.add(off).cast());
        let v1 = _mm512_loadu_si512(ptr.add(off + 64).cast());
        let v2 = _mm512_loadu_si512(ptr.add(off + 128).cast());
        let v3 = _mm512_loadu_si512(ptr.add(off + 192).cast());
        if (_mm512_cmpeq_epi8_mask(v0, zero)
            | _mm512_cmpeq_epi8_mask(v1, zero)
            | _mm512_cmpeq_epi8_mask(v2, zero)
            | _mm512_cmpeq_epi8_mask(v3, zero))
            != 0
        {
            return (true, 0);
        }
        count += (_mm512_cmpeq_epi8_mask(v0, nl).count_ones()
            + _mm512_cmpeq_epi8_mask(v1, nl).count_ones()
            + _mm512_cmpeq_epi8_mask(v2, nl).count_ones()
            + _mm512_cmpeq_epi8_mask(v3, nl).count_ones())
            as u64;
        off += 256;
    }
    while off + 64 <= len {
        let v = _mm512_loadu_si512(ptr.add(off).cast());
        if _mm512_cmpeq_epi8_mask(v, zero) != 0 {
            return (true, 0);
        }
        count += _mm512_cmpeq_epi8_mask(v, nl).count_ones() as u64;
        off += 64;
    }
    let rem = len - off;
    if rem > 0 {
        let tail_mask = u64::MAX >> (64 - rem);
        let v = _mm512_maskz_loadu_epi8(tail_mask, ptr.add(off).cast());
        if (_mm512_cmpeq_epi8_mask(v, zero) & tail_mask) != 0 {
            return (true, 0);
        }
        count += _mm512_cmpeq_epi8_mask(v, nl).count_ones() as u64;
    }
    (false, count)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe fn scan_lf_and_nul_avx2(slice: &[u8]) -> (bool, u64) {
    use core::arch::x86_64::{
        _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8,
        _mm256_or_si256, _mm256_set1_epi8, _mm256_setzero_si256,
    };
    let (zero, nl) = (_mm256_setzero_si256(), _mm256_set1_epi8(b'\n' as i8));
    let (ptr, len) = (slice.as_ptr(), slice.len());
    let (mut off, mut count) = (0usize, 0u64);
    while off + 128 <= len {
        let v0 = _mm256_loadu_si256(ptr.add(off).cast());
        let v1 = _mm256_loadu_si256(ptr.add(off + 32).cast());
        let v2 = _mm256_loadu_si256(ptr.add(off + 64).cast());
        let v3 = _mm256_loadu_si256(ptr.add(off + 96).cast());
        let nul_or = _mm256_or_si256(
            _mm256_or_si256(
                _mm256_cmpeq_epi8(v0, zero),
                _mm256_cmpeq_epi8(v1, zero),
            ),
            _mm256_or_si256(
                _mm256_cmpeq_epi8(v2, zero),
                _mm256_cmpeq_epi8(v3, zero),
            ),
        );
        if _mm256_movemask_epi8(nul_or) != 0 {
            return (true, 0);
        }
        count += ((_mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, nl)) as u32)
            .count_ones()
            + (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, nl)) as u32)
                .count_ones()
            + (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v2, nl)) as u32)
                .count_ones()
            + (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v3, nl)) as u32)
                .count_ones()) as u64;
        off += 128;
    }
    while off + 32 <= len {
        let v = _mm256_loadu_si256(ptr.add(off).cast());
        if _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, zero)) != 0 {
            return (true, 0);
        }
        count += (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, nl)) as u32)
            .count_ones() as u64;
        off += 32;
    }
    let (tail_nul, tail_lf) = scan_lf_and_nul_scalar(&slice[off..]);
    if tail_nul { (true, 0) } else { (false, count + tail_lf) }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe fn scan_lf_and_nul_neon(slice: &[u8]) -> (bool, u64) {
    use core::arch::aarch64::{
        vaddvq_u8, vandq_u8, vceqq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8,
        vorrq_u8,
    };
    let (zero, nl, one) = (vdupq_n_u8(0), vdupq_n_u8(b'\n'), vdupq_n_u8(1));
    let (ptr, len) = (slice.as_ptr(), slice.len());
    let (mut off, mut count) = (0usize, 0u64);
    while off + 64 <= len {
        let (v0, v1, v2, v3) = (
            vld1q_u8(ptr.add(off)),
            vld1q_u8(ptr.add(off + 16)),
            vld1q_u8(ptr.add(off + 32)),
            vld1q_u8(ptr.add(off + 48)),
        );
        let nul_or = vorrq_u8(
            vorrq_u8(vceqq_u8(v0, zero), vceqq_u8(v1, zero)),
            vorrq_u8(vceqq_u8(v2, zero), vceqq_u8(v3, zero)),
        );
        if vmaxvq_u8(nul_or) != 0 {
            return (true, 0);
        }
        let s = vaddvq_u8(vandq_u8(vceqq_u8(v0, nl), one)) as u64
            + vaddvq_u8(vandq_u8(vceqq_u8(v1, nl), one)) as u64
            + vaddvq_u8(vandq_u8(vceqq_u8(v2, nl), one)) as u64
            + vaddvq_u8(vandq_u8(vceqq_u8(v3, nl), one)) as u64;
        count += s;
        off += 64;
    }
    let (tail_nul, tail_lf) = scan_lf_and_nul_scalar(&slice[off..]);
    if tail_nul { (true, 0) } else { (false, count + tail_lf) }
}

/// Given a line that possibly ends with a terminator, return that line without
/// the terminator.
#[inline(always)]
pub(crate) fn without_terminator(
    bytes: &[u8],
    line_term: LineTerminator,
) -> &[u8] {
    let line_term = line_term.as_bytes();
    let start = bytes.len().saturating_sub(line_term.len());
    if bytes.get(start..) == Some(line_term) {
        return &bytes[..bytes.len() - line_term.len()];
    }
    bytes
}

/// Return the start and end offsets of the lines containing the given range
/// of bytes.
///
/// Line terminators are considered part of the line they terminate.
#[inline(always)]
pub(crate) fn locate(bytes: &[u8], line_term: u8, range: Match) -> Match {
    let line_start =
        bytes[..range.start()].rfind_byte(line_term).map_or(0, |i| i + 1);
    let line_end =
        if range.end() > line_start && bytes[range.end() - 1] == line_term {
            range.end()
        } else {
            bytes[range.end()..]
                .find_byte(line_term)
                .map_or(bytes.len(), |i| range.end() + i + 1)
        };
    Match::new(line_start, line_end)
}

/// Returns the minimal starting offset of the line that occurs `count` lines
/// before the last line in `bytes`.
///
/// Lines are terminated by `line_term`. If `count` is zero, then this returns
/// the starting offset of the last line in `bytes`.
///
/// If `bytes` ends with a line terminator, then the terminator itself is
/// considered part of the last line.
pub(crate) fn preceding(bytes: &[u8], line_term: u8, count: usize) -> usize {
    preceding_by_pos(bytes, bytes.len(), line_term, count)
}

/// Returns the minimal starting offset of the line that occurs `count` lines
/// before the line containing `pos`. Lines are terminated by `line_term`.
/// If `count` is zero, then this returns the starting offset of the line
/// containing `pos`.
///
/// If `pos` points just past a line terminator, then it is considered part of
/// the line that it terminates. For example, given `bytes = b"abc\nxyz\n"`
/// and `pos = 7`, `preceding(bytes, pos, b'\n', 0)` returns `4` (as does `pos
/// = 8`) and `preceding(bytes, pos, `b'\n', 1)` returns `0`.
fn preceding_by_pos(
    bytes: &[u8],
    mut pos: usize,
    line_term: u8,
    mut count: usize,
) -> usize {
    if pos == 0 {
        return 0;
    }
    if bytes[pos - 1] == line_term {
        pos -= 1;
    }
    while let Some(i) = bytes[..pos].rfind_byte(line_term) {
        if count == 0 {
            return i + 1;
        }
        if i == 0 {
            return 0;
        }
        count -= 1;
        pos = i;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHERLOCK: &'static str = "\
For the Doctor Watsons of this world, as opposed to the Sherlock
Holmeses, success in the province of detective work must always
be, to a very large extent, the result of luck. Sherlock Holmes
can extract a clew from a wisp of straw or a flake of cigar ash;
but Doctor Watson has to have it taken out for him and dusted,
and exhibited clearly, with a label attached.\
";

    fn m(start: usize, end: usize) -> Match {
        Match::new(start, end)
    }

    fn lines(text: &str) -> Vec<&str> {
        let mut results = vec![];
        let mut it = LineStep::new(b'\n', 0, text.len());
        while let Some(m) = it.next_match(text.as_bytes()) {
            results.push(&text[m]);
        }
        results
    }

    fn line_ranges(text: &str) -> Vec<std::ops::Range<usize>> {
        let mut results = vec![];
        let mut it = LineStep::new(b'\n', 0, text.len());
        while let Some(m) = it.next_match(text.as_bytes()) {
            results.push(m.start()..m.end());
        }
        results
    }

    fn rest<'t>(it: &mut LineStep, text: &'t str) -> Vec<&'t str> {
        let mut results = vec![];
        while let Some((s, e)) = it.next(text.as_bytes()) {
            results.push(&text[s..e]);
        }
        results
    }

    fn prev(text: &str, pos: usize, count: usize) -> usize {
        preceding_by_pos(text.as_bytes(), pos, b'\n', count)
    }

    fn loc(text: &str, start: usize, end: usize) -> Match {
        locate(text.as_bytes(), b'\n', Match::new(start, end))
    }

    #[test]
    fn line_count() {
        assert_eq!(0, count(b"", b'\n'));
        assert_eq!(1, count(b"\n", b'\n'));
        assert_eq!(2, count(b"\n\n", b'\n'));
        assert_eq!(2, count(b"a\nb\nc", b'\n'));

        for len in [0usize, 1, 7, 63, 64, 65, 127, 128, 255, 256, 257, 513] {
            let mut buf = vec![b'x'; len];
            for i in (0..len).step_by(5) {
                buf[i] = b'\n';
            }
            let expected = buf.iter().filter(|&&b| b == b'\n').count() as u64;
            assert_eq!(expected, count(&buf, b'\n'));
            assert_eq!(
                (false, expected),
                scan_nul_and_count_lf(&buf, true, true)
            );
            if len > 0 {
                let prev = buf[len - 1];
                buf[len - 1] = 0;
                let exp_nul =
                    buf.iter().filter(|&&b| b == b'\n').count() as u64;
                assert!(scan_nul_and_count_lf(&buf, true, true).0);
                assert_eq!(
                    (false, exp_nul),
                    scan_nul_and_count_lf(&buf, false, true)
                );
                buf[len - 1] = prev;
            }
        }
        for len in (0usize..=160).chain([255, 256, 257, 4096, 65537]) {
            let mut buf = vec![b'a'; len];
            for i in (0..len).step_by(7) {
                buf[i] = b'\n';
            }
            let check = |s: &[u8]| {
                let sc = scan_lf_and_nul_scalar(s);
                assert_eq!(sc, scan_nul_and_count_lf(s, true, true));
                for term in [b'\n', 0u8, b'\r'] {
                    let exp = count_byte_scalar(s, term);
                    assert_eq!(exp, count(s, term));
                    #[cfg(target_arch = "x86_64")]
                    {
                        if std::is_x86_feature_detected!("avx2") {
                            assert_eq!(exp, unsafe {
                                count_byte_avx2(s, term)
                            });
                        }
                        if std::is_x86_feature_detected!("avx512bw") {
                            assert_eq!(exp, unsafe {
                                count_byte_avx512(s, term)
                            });
                        }
                    }
                }
                #[cfg(target_arch = "x86_64")]
                {
                    if std::is_x86_feature_detected!("avx2") {
                        assert_eq!(sc, unsafe { scan_lf_and_nul_avx2(s) });
                    }
                    if std::is_x86_feature_detected!("avx512bw") {
                        assert_eq!(sc, unsafe { scan_lf_and_nul_avx512(s) });
                    }
                }
            };
            check(&buf);
            for pos in [
                0,
                31,
                32,
                63,
                64,
                127,
                128,
                255,
                256,
                len / 2,
                len.saturating_sub(1),
            ] {
                if pos < len {
                    let saved = buf[pos];
                    buf[pos] = 0;
                    check(&buf);
                    buf[pos] = saved;
                }
            }
        }
    }

    #[test]
    fn line_locate() {
        let t = SHERLOCK;
        let lines = line_ranges(t);

        assert_eq!(
            loc(t, lines[0].start, lines[0].end),
            m(lines[0].start, lines[0].end)
        );
        assert_eq!(
            loc(t, lines[0].start + 1, lines[0].end),
            m(lines[0].start, lines[0].end)
        );
        assert_eq!(
            loc(t, lines[0].end - 1, lines[0].end),
            m(lines[0].start, lines[0].end)
        );
        assert_eq!(
            loc(t, lines[0].end, lines[0].end),
            m(lines[1].start, lines[1].end)
        );

        assert_eq!(
            loc(t, lines[5].start, lines[5].end),
            m(lines[5].start, lines[5].end)
        );
        assert_eq!(
            loc(t, lines[5].start + 1, lines[5].end),
            m(lines[5].start, lines[5].end)
        );
        assert_eq!(
            loc(t, lines[5].end - 1, lines[5].end),
            m(lines[5].start, lines[5].end)
        );
        assert_eq!(
            loc(t, lines[5].end, lines[5].end),
            m(lines[5].start, lines[5].end)
        );
    }

    #[test]
    fn line_locate_weird() {
        assert_eq!(loc("", 0, 0), m(0, 0));

        assert_eq!(loc("\n", 0, 1), m(0, 1));
        assert_eq!(loc("\n", 1, 1), m(1, 1));

        assert_eq!(loc("\n\n", 0, 0), m(0, 1));
        assert_eq!(loc("\n\n", 0, 1), m(0, 1));
        assert_eq!(loc("\n\n", 1, 1), m(1, 2));
        assert_eq!(loc("\n\n", 1, 2), m(1, 2));
        assert_eq!(loc("\n\n", 2, 2), m(2, 2));

        assert_eq!(loc("a\nb\nc", 0, 1), m(0, 2));
        assert_eq!(loc("a\nb\nc", 1, 2), m(0, 2));
        assert_eq!(loc("a\nb\nc", 2, 3), m(2, 4));
        assert_eq!(loc("a\nb\nc", 3, 4), m(2, 4));
        assert_eq!(loc("a\nb\nc", 4, 5), m(4, 5));
        assert_eq!(loc("a\nb\nc", 5, 5), m(4, 5));
    }

    #[test]
    fn line_iter() {
        assert_eq!(lines("abc"), vec!["abc"]);

        assert_eq!(lines("abc\n"), vec!["abc\n"]);
        assert_eq!(lines("abc\nxyz"), vec!["abc\n", "xyz"]);
        assert_eq!(lines("abc\nxyz\n"), vec!["abc\n", "xyz\n"]);

        assert_eq!(lines("abc\n\n"), vec!["abc\n", "\n"]);
        assert_eq!(lines("abc\n\n\n"), vec!["abc\n", "\n", "\n"]);
        assert_eq!(lines("abc\n\nxyz"), vec!["abc\n", "\n", "xyz"]);
        assert_eq!(lines("abc\n\nxyz\n"), vec!["abc\n", "\n", "xyz\n"]);
        assert_eq!(lines("abc\nxyz\n\n"), vec!["abc\n", "xyz\n", "\n"]);

        assert_eq!(lines("\n"), vec!["\n"]);
        assert_eq!(lines(""), Vec::<&str>::new());
    }

    #[test]
    fn line_iter_empty() {
        let mut it = LineStep::new(b'\n', 0, 0);
        assert_eq!(it.next(b"abc"), None);
    }

    #[test]
    fn line_step_advance_to() {
        let t = "abc\nxyz\nfoo\n";
        let mut it = LineStep::new(b'\n', 0, t.len());
        assert_eq!(it.next(t.as_bytes()), Some((0, 4)));
        it.advance_to(5);
        assert_eq!(it.next(t.as_bytes()), Some((5, 8)));
        it.advance_to(1);
        assert_eq!(rest(&mut it, t), vec!["bc\n", "xyz\n", "foo\n"]);
    }

    #[test]
    fn line_step_advance_to_matches_new() {
        let t = "a\n\nbc\nd";
        for start in 0..=t.len() {
            for end in start..=t.len() {
                for consumed in 0..=5 {
                    for pos in 0..=end {
                        let mut moved = LineStep::new(b'\n', start, end);
                        for _ in 0..consumed {
                            moved.next(t.as_bytes());
                        }
                        moved.advance_to(pos);
                        let mut fresh = LineStep::new(b'\n', pos, end);
                        assert_eq!(
                            rest(&mut moved, t),
                            rest(&mut fresh, t),
                            "start: {}, end: {}, consumed: {}, pos: {}",
                            start,
                            end,
                            consumed,
                            pos,
                        );
                    }
                }
            }
        }
    }

    #[test]
    #[should_panic]
    fn line_step_advance_to_past_end() {
        let mut it = LineStep::new(b'\n', 4, 8);
        it.advance_to(9);
    }

    #[test]
    fn preceding_lines_doc() {
        // These are the examples mentions in the documentation of `preceding`.
        let bytes = b"abc\nxyz\n";
        assert_eq!(4, preceding_by_pos(bytes, 7, b'\n', 0));
        assert_eq!(4, preceding_by_pos(bytes, 8, b'\n', 0));
        assert_eq!(0, preceding_by_pos(bytes, 7, b'\n', 1));
        assert_eq!(0, preceding_by_pos(bytes, 8, b'\n', 1));
    }

    #[test]
    fn preceding_lines_sherlock() {
        let t = SHERLOCK;
        let lines = line_ranges(t);

        // The following tests check the count == 0 case, i.e., finding the
        // beginning of the line containing the given position.
        assert_eq!(0, prev(t, 0, 0));
        assert_eq!(0, prev(t, 1, 0));
        // The line terminator is addressed by `end-1` and terminates the line
        // it is part of.
        assert_eq!(0, prev(t, lines[0].end - 1, 0));
        assert_eq!(lines[0].start, prev(t, lines[0].end, 0));
        // The end position of line addresses the byte immediately following a
        // line terminator, which puts it on the following line.
        assert_eq!(lines[1].start, prev(t, lines[0].end + 1, 0));

        // Now tests for count > 0.
        assert_eq!(0, prev(t, 0, 1));
        assert_eq!(0, prev(t, 0, 2));
        assert_eq!(0, prev(t, 1, 1));
        assert_eq!(0, prev(t, 1, 2));
        assert_eq!(0, prev(t, lines[0].end - 1, 1));
        assert_eq!(0, prev(t, lines[0].end - 1, 2));
        assert_eq!(0, prev(t, lines[0].end, 1));
        assert_eq!(0, prev(t, lines[0].end, 2));
        assert_eq!(lines[3].start, prev(t, lines[4].end - 1, 1));
        assert_eq!(lines[3].start, prev(t, lines[4].end, 1));
        assert_eq!(lines[4].start, prev(t, lines[4].end + 1, 1));

        // The last line has no line terminator.
        assert_eq!(lines[5].start, prev(t, lines[5].end, 0));
        assert_eq!(lines[5].start, prev(t, lines[5].end - 1, 0));
        assert_eq!(lines[4].start, prev(t, lines[5].end, 1));
        assert_eq!(lines[0].start, prev(t, lines[5].end, 5));
    }

    #[test]
    fn preceding_lines_short() {
        let t = "a\nb\nc\nd\ne\nf\n";
        let lines = line_ranges(t);
        assert_eq!(12, t.len());

        assert_eq!(lines[5].start, prev(t, lines[5].end, 0));
        assert_eq!(lines[4].start, prev(t, lines[5].end, 1));
        assert_eq!(lines[3].start, prev(t, lines[5].end, 2));
        assert_eq!(lines[2].start, prev(t, lines[5].end, 3));
        assert_eq!(lines[1].start, prev(t, lines[5].end, 4));
        assert_eq!(lines[0].start, prev(t, lines[5].end, 5));
        assert_eq!(lines[0].start, prev(t, lines[5].end, 6));

        assert_eq!(lines[5].start, prev(t, lines[5].end - 1, 0));
        assert_eq!(lines[4].start, prev(t, lines[5].end - 1, 1));
        assert_eq!(lines[3].start, prev(t, lines[5].end - 1, 2));
        assert_eq!(lines[2].start, prev(t, lines[5].end - 1, 3));
        assert_eq!(lines[1].start, prev(t, lines[5].end - 1, 4));
        assert_eq!(lines[0].start, prev(t, lines[5].end - 1, 5));
        assert_eq!(lines[0].start, prev(t, lines[5].end - 1, 6));

        assert_eq!(lines[4].start, prev(t, lines[5].start, 0));
        assert_eq!(lines[3].start, prev(t, lines[5].start, 1));
        assert_eq!(lines[2].start, prev(t, lines[5].start, 2));
        assert_eq!(lines[1].start, prev(t, lines[5].start, 3));
        assert_eq!(lines[0].start, prev(t, lines[5].start, 4));
        assert_eq!(lines[0].start, prev(t, lines[5].start, 5));

        assert_eq!(lines[3].start, prev(t, lines[4].end - 1, 1));
        assert_eq!(lines[2].start, prev(t, lines[4].start, 1));

        assert_eq!(lines[2].start, prev(t, lines[3].end - 1, 1));
        assert_eq!(lines[1].start, prev(t, lines[3].start, 1));

        assert_eq!(lines[1].start, prev(t, lines[2].end - 1, 1));
        assert_eq!(lines[0].start, prev(t, lines[2].start, 1));

        assert_eq!(lines[0].start, prev(t, lines[1].end - 1, 1));
        assert_eq!(lines[0].start, prev(t, lines[1].start, 1));

        assert_eq!(lines[0].start, prev(t, lines[0].end - 1, 1));
        assert_eq!(lines[0].start, prev(t, lines[0].start, 1));
    }

    #[test]
    fn preceding_lines_empty1() {
        let t = "\n\n\nd\ne\nf\n";
        let lines = line_ranges(t);
        assert_eq!(9, t.len());

        assert_eq!(lines[0].start, prev(t, lines[0].end, 0));
        assert_eq!(lines[0].start, prev(t, lines[0].end, 1));
        assert_eq!(lines[1].start, prev(t, lines[1].end, 0));
        assert_eq!(lines[0].start, prev(t, lines[1].end, 1));

        assert_eq!(lines[5].start, prev(t, lines[5].end, 0));
        assert_eq!(lines[4].start, prev(t, lines[5].end, 1));
        assert_eq!(lines[3].start, prev(t, lines[5].end, 2));
        assert_eq!(lines[2].start, prev(t, lines[5].end, 3));
        assert_eq!(lines[1].start, prev(t, lines[5].end, 4));
        assert_eq!(lines[0].start, prev(t, lines[5].end, 5));
        assert_eq!(lines[0].start, prev(t, lines[5].end, 6));
    }

    #[test]
    fn preceding_lines_empty2() {
        let t = "a\n\n\nd\ne\nf\n";
        let lines = line_ranges(t);
        assert_eq!(10, t.len());

        assert_eq!(lines[0].start, prev(t, lines[0].end, 0));
        assert_eq!(lines[0].start, prev(t, lines[0].end, 1));
        assert_eq!(lines[1].start, prev(t, lines[1].end, 0));
        assert_eq!(lines[0].start, prev(t, lines[1].end, 1));

        assert_eq!(lines[5].start, prev(t, lines[5].end, 0));
        assert_eq!(lines[4].start, prev(t, lines[5].end, 1));
        assert_eq!(lines[3].start, prev(t, lines[5].end, 2));
        assert_eq!(lines[2].start, prev(t, lines[5].end, 3));
        assert_eq!(lines[1].start, prev(t, lines[5].end, 4));
        assert_eq!(lines[0].start, prev(t, lines[5].end, 5));
        assert_eq!(lines[0].start, prev(t, lines[5].end, 6));
    }
}
