/*!
Zen 5 512-bit AVX-512 case-folded rare-pair line prefilter and sound `Hir`
trigram algebra for `ZenGrep` (`zrg`).

Both inspect `regex_syntax::hir::Hir` after `regex-syntax` expands Unicode/byte
case-folding tables. The prefilter looks for a run of ASCII bytes, so a class
containing a non-ASCII scalar ends the run. The exceptions are the only two
ASCII letters with a non-ASCII case fold: `[sS\u{017f}]` and `[kK\u{212a}]`
stay in the run, and every occurrence of the non-ASCII character itself is
reported as a candidate of its own (see `ExoticFolds`).
*/

use std::ops::Range;

use regex_syntax::hir::{self, Hir, HirKind, LookSet};

#[inline]
fn byte_rarity_rank(lower_or_exact: u8, is_case_folded: bool) -> u16 {
    let base: u16 = match lower_or_exact {
        b'q' | b'z' | b'x' | b'j' => 4,
        b'k' | b'v' | b'#' | b'$' | b'@' | b'^' | b'~' | b'`' => 8,
        b'_' | b':' | b'/' | b'\\' | b'=' | b'+' | b'*' | b'&' | b'|' => 12,
        b'0'..=b'9' => 16,
        b'b' | b'p' | b'y' | b'g' | b'f' | b'w' => 24,
        b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'<' | b'>' | b'-'
        | b'.' => 28,
        b'm' | b'u' | b'c' | b'd' => 40,
        b'l' | b'h' | b'r' | b'n' | b's' => 64,
        b'i' | b'o' | b'a' | b't' => 88,
        b'e' => 104,
        b' ' | b'\t' => 220,
        _ => 32,
    };
    if is_case_folded { base * 2 } else { base }
}

/// Matches byte `b` iff `(b | mask) == target`. When `exotic`, the character
/// may also be the non-ASCII case fold of `target` (`s` or `k`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FoldAtom {
    mask: u8,
    target: u8,
    exotic: bool,
}

/// UTF-8 of U+017F LATIN SMALL LETTER LONG S, which case-folds to `s`.
const LONG_S: &[u8] = "\u{017f}".as_bytes();
/// UTF-8 of U+212A KELVIN SIGN, which case-folds to `k`.
const KELVIN: &[u8] = "\u{212a}".as_bytes();

/// The non-ASCII characters that a run of `FoldAtom`s can match.
///
/// A prefilter hit only has to land in a line at or before the first matching
/// one. A match spells the run either entirely in the bytes the kernels look
/// for, or with one of these characters somewhere on the same line. So an
/// occurrence of one is itself a sound candidate, whatever surrounds it, and
/// neither its position within the run nor its longer encoding matters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ExoticFolds {
    long_s: bool,
    kelvin: bool,
}

impl ExoticFolds {
    fn of_run(run: &[FoldAtom]) -> Self {
        let has = |b: u8| run.iter().any(|a| a.exotic && a.target == b);
        Self { long_s: has(b's'), kelvin: has(b'k') }
    }

    fn union(self, other: Self) -> Self {
        Self {
            long_s: self.long_s || other.long_s,
            kelvin: self.kelvin || other.kelvin,
        }
    }

    #[inline(always)]
    fn any(self) -> bool {
        self.long_s || self.kelvin
    }

    #[inline(always)]
    fn starts_at(self, haystack: &[u8], at: usize) -> bool {
        let rest = &haystack[at..];
        (self.long_s && rest.starts_with(LONG_S))
            || (self.kelvin && rest.starts_with(KELVIN))
    }

    /// The first occurrence that starts within `range`.
    #[inline]
    fn first_in(
        self,
        haystack: &[u8],
        mut range: Range<usize>,
    ) -> Option<usize> {
        if !self.any() || haystack[range.clone()].is_ascii() {
            return None;
        }
        range.find(|&at| self.starts_at(haystack, at))
    }

    /// How many of the characters are wanted.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[inline(always)]
    fn count(self) -> usize {
        usize::from(self.long_s) + usize::from(self.kelvin)
    }

    /// The first two bytes of each character, the wanted ones first.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[inline(always)]
    fn lead_pairs(self) -> [[u8; 2]; 2] {
        let (s, k) = ([LONG_S[0], LONG_S[1]], [KELVIN[0], KELVIN[1]]);
        [if self.long_s { s } else { k }, if self.kelvin { k } else { s }]
    }

    /// The first occurrence among the lead pairs at `base + i` for every bit
    /// `i` of `leads`, or `usize::MAX`.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[cold]
    fn first_of(self, haystack: &[u8], base: usize, mut leads: u64) -> usize {
        while leads != 0 {
            let at = base + leads.trailing_zeros() as usize;
            if self.starts_at(haystack, at) {
                return at;
            }
            leads &= leads - 1;
        }
        usize::MAX
    }
}

#[inline(always)]
fn for_each_class_elem(
    cls: &hir::Class,
    mut f: impl FnMut(&[u8], bool) -> bool,
) -> bool {
    match *cls {
        hir::Class::Unicode(ref c) => {
            let mut tmp = [0u8; 4];
            for r in c.iter() {
                let span_exceeds_8 =
                    (r.end() as u32).saturating_sub(r.start() as u32) > 8;
                for ch in r.start()..=r.end() {
                    if !f(ch.encode_utf8(&mut tmp).as_bytes(), span_exceeds_8)
                    {
                        return false;
                    }
                }
            }
        }
        hir::Class::Bytes(ref c) => {
            for r in c.iter() {
                let span_exceeds_8 = r.end().saturating_sub(r.start()) > 8;
                for b in r.start()..=r.end() {
                    if !f(&[b], span_exceeds_8) {
                        return false;
                    }
                }
            }
        }
    }
    true
}

impl FoldAtom {
    #[inline(always)]
    fn exact(b: u8) -> Option<Self> {
        (!matches!(b, b'\n' | b'\r' | 0)).then_some(Self {
            mask: 0,
            target: b,
            exotic: false,
        })
    }

    #[inline(always)]
    fn from_class(cls: &hir::Class) -> Option<Self> {
        let (mut count, mut first, mut second) = (0u32, 0u8, 0u8);
        let mut exotic = None;
        let ok = for_each_class_elem(cls, |bytes, _| {
            let folds_to = match bytes {
                LONG_S => Some(b's'),
                KELVIN => Some(b'k'),
                _ => None,
            };
            if folds_to.is_some() && exotic.is_none() {
                exotic = folds_to;
                return true;
            }
            if bytes.len() != 1
                || bytes[0] > 0x7f
                || Self::exact(bytes[0]).is_none()
            {
                return false;
            }
            match count {
                0 => first = bytes[0],
                1 => second = bytes[0],
                _ => return false,
            }
            count += 1;
            true
        });
        if !ok {
            return None;
        }
        match count {
            1 if exotic.is_none() => Self::exact(first),
            2 => {
                let (lo, hi) =
                    (first.to_ascii_lowercase(), first.to_ascii_uppercase());
                (lo.is_ascii_lowercase()
                    && ((first == hi && second == lo)
                        || (first == lo && second == hi))
                    && exotic.is_none_or(|b| b == lo))
                .then_some(Self {
                    mask: 0x20,
                    target: lo,
                    exotic: exotic.is_some(),
                })
            }
            _ => None,
        }
    }
}

#[inline]
fn peel_captures(mut hir: &Hir) -> &Hir {
    while let HirKind::Capture(hir::Capture { ref sub, .. }) = *hir.kind() {
        hir = sub;
    }
    hir
}

fn collect_mandatory_runs(
    hir: &Hir,
    cur: &mut Vec<FoldAtom>,
    best: &mut Vec<FoldAtom>,
) {
    let flush = |cur: &mut Vec<FoldAtom>, best: &mut Vec<FoldAtom>| {
        if score_run(cur) > score_run(best) {
            *best = cur.clone();
        }
        cur.clear();
    };
    let push_or_flush = |atom: Option<FoldAtom>,
                         cur: &mut Vec<FoldAtom>,
                         best: &mut Vec<FoldAtom>| {
        if let Some(a) = atom {
            if cur.len() < 64 {
                cur.push(a);
            }
        } else {
            flush(cur, best);
        }
    };

    match *hir.kind() {
        HirKind::Empty => {}
        HirKind::Look(_) | HirKind::Alternation(_) => flush(cur, best),
        HirKind::Literal(hir::Literal(ref bytes)) => {
            for &b in bytes {
                push_or_flush(FoldAtom::exact(b), cur, best);
            }
        }
        HirKind::Class(ref cls) => {
            push_or_flush(FoldAtom::from_class(cls), cur, best)
        }
        HirKind::Capture(hir::Capture { ref sub, .. }) => {
            collect_mandatory_runs(sub, cur, best)
        }
        HirKind::Concat(ref subs) => {
            for sub in subs {
                collect_mandatory_runs(sub, cur, best);
            }
        }
        HirKind::Repetition(ref rep) => {
            flush(cur, best);
            if rep.min >= 1 {
                collect_mandatory_runs(&rep.sub, cur, best);
                flush(cur, best);
            }
        }
    }
}

fn score_run(run: &[FoldAtom]) -> u32 {
    if run.len() < 2 {
        return 0;
    }
    let mut best_two = (u16::MAX, u16::MAX);
    for a in run {
        let r = byte_rarity_rank(a.target, a.mask != 0);
        if r < best_two.0 {
            best_two = (r, best_two.0);
        } else if r < best_two.1 {
            best_two.1 = r;
        }
    }
    if best_two.0 >= 220 {
        return 0;
    }
    (run.len() as u32) * 32
        + 500u32.saturating_sub((best_two.0 + best_two.1) as u32)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SimdTier {
    #[cfg(target_arch = "x86_64")]
    Avx512,
    #[cfg(target_arch = "x86_64")]
    Avx2,
    /// 16-byte vectors with a byte shuffle, so Teddy still works.
    #[cfg(target_arch = "x86_64")]
    Ssse3,
    /// 16-byte vectors, but only for a single literal: no byte shuffle.
    #[cfg(target_arch = "x86_64")]
    Sse2,
    #[cfg(target_arch = "aarch64")]
    Neon,
    Scalar,
}

impl SimdTier {
    /// Whether the tier has a kernel for alternations.
    pub(crate) fn has_teddy(self) -> bool {
        #[cfg(target_arch = "x86_64")]
        if self == Self::Sse2 {
            return false;
        }
        self != Self::Scalar
    }

    /// Whether that kernel is known to beat the regex engine's own Teddy at
    /// this many case sensitive literals. Past 8 it has to look up twice as
    /// much, which only AVX-512 makes up for. NEON has not been measured.
    fn has_fast_exact_teddy(self, literals: usize) -> bool {
        #[cfg(target_arch = "x86_64")]
        let fast =
            self == Self::Avx512 || (self == Self::Avx2 && literals <= 8);
        #[cfg(not(target_arch = "x86_64"))]
        let fast = {
            let _ = literals;
            false
        };
        fast
    }
}

/// Hardware tier, capped by `ZRG_SIMD_TIER` (read once per process; the
/// vendored `memchr` honours the same knob).
pub(crate) fn detect_simd_tier() -> SimdTier {
    static TIER: std::sync::OnceLock<SimdTier> = std::sync::OnceLock::new();
    *TIER.get_or_init(detect_simd_tier_uncached)
}

fn detect_simd_tier_uncached() -> SimdTier {
    if let Some(ov) = std::env::var_os("ZRG_SIMD_TIER") {
        let s = ov.to_string_lossy();
        let t = s.trim();
        if !t.is_empty() && !t.eq_ignore_ascii_case("auto") {
            if t.eq_ignore_ascii_case("scalar") {
                return SimdTier::Scalar;
            }
            #[cfg(target_arch = "x86_64")]
            if t.eq_ignore_ascii_case("sse2") {
                return SimdTier::Sse2;
            }
            #[cfg(target_arch = "x86_64")]
            if t.eq_ignore_ascii_case("ssse3")
                && std::is_x86_feature_detected!("ssse3")
            {
                return SimdTier::Ssse3;
            }
            #[cfg(target_arch = "x86_64")]
            if (t.eq_ignore_ascii_case("avx512")
                || t.eq_ignore_ascii_case("avx-512"))
                && std::is_x86_feature_detected!("avx512f")
                && std::is_x86_feature_detected!("avx512bw")
            {
                return SimdTier::Avx512;
            }
            #[cfg(target_arch = "x86_64")]
            if t.eq_ignore_ascii_case("avx2")
                && std::is_x86_feature_detected!("avx2")
            {
                return SimdTier::Avx2;
            }
            #[cfg(target_arch = "aarch64")]
            if t.eq_ignore_ascii_case("neon") {
                return SimdTier::Neon;
            }
            static WARNED_BAD_TIER: std::sync::Once = std::sync::Once::new();
            WARNED_BAD_TIER.call_once(|| {
                eprintln!(
                    "zrg: ignoring unsupported ZRG_SIMD_TIER={t:?} on this CPU (valid: auto, avx512, avx2, ssse3, sse2, neon, scalar)"
                );
            });
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx512f")
            && std::is_x86_feature_detected!("avx512bw")
        {
            return SimdTier::Avx512;
        }
        if std::is_x86_feature_detected!("avx2") {
            return SimdTier::Avx2;
        }
        if std::is_x86_feature_detected!("ssse3") {
            return SimdTier::Ssse3;
        }
        SimdTier::Sse2
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        SimdTier::Neon
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little"),
    )))]
    SimdTier::Scalar
}

/// Human-readable label describing the active SIMD prefilter hardware tier.
pub fn active_simd_tier_label() -> &'static str {
    match detect_simd_tier() {
        #[cfg(target_arch = "x86_64")]
        SimdTier::Avx512 => {
            "AVX-512 F+BW (512-bit Teddy-512 nibble LUT, 64 B/iter)"
        }
        #[cfg(target_arch = "x86_64")]
        SimdTier::Avx2 => "AVX2 (256-bit Teddy-256 nibble LUT, 32 B/iter)",
        #[cfg(target_arch = "x86_64")]
        SimdTier::Ssse3 => "SSSE3 (128-bit Teddy-128 nibble LUT, 16 B/iter)",
        #[cfg(target_arch = "x86_64")]
        SimdTier::Sse2 => "SSE2 (128-bit single-literal rare pair, 16 B/iter)",
        #[cfg(target_arch = "aarch64")]
        SimdTier::Neon => {
            "ARM64 NEON (128-bit vqtbl1q_u8 nibble LUT, 16 B/iter)"
        }
        SimdTier::Scalar => "Scalar byte-table fallback (no wide SIMD active)",
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SingleCaseFoldPrefilter {
    masks: Box<[u8]>,
    targets: Box<[u8]>,
    idx1: usize,
    idx2: usize,
    idx3: usize,
    mask1: u8,
    target1: u8,
    mask2: u8,
    target2: u8,
    mask3: u8,
    target3: u8,
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    max_idx: usize,
    selectivity_score: u32,
    simd_tier: SimdTier,
    exotics: ExoticFolds,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[derive(Clone, Debug)]
struct TeddyLut {
    triple_idx: [usize; 16],
    max_triple_idx: usize,
    max_branch_len: usize,
    has_bank_b: bool,
    /// `[bank (A=0, B=1)][byte_pos (0..3)][nibble (lo=0, hi=1)][lane (0..16)]` (192 B total).
    /// The kernels skip the last position's high nibble: that rules out too few
    /// of the hits, all of which are verified, to be worth its lookups.
    luts: [[[[u8; 16]; 2]; 3]; 2],
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl TeddyLut {
    fn from_branches(branches: &[SingleCaseFoldPrefilter]) -> Self {
        let mut triple_idx = [0usize; 16];
        let (mut max_triple_idx, mut max_branch_len) = (0usize, 0usize);
        let mut luts = [[[[0u8; 16]; 2]; 3]; 2];
        for (bi, b) in branches.iter().enumerate() {
            max_branch_len = max_branch_len.max(b.targets.len());
            let bit = 1u8 << (bi & 7);
            let bank = &mut luts[bi >> 3];
            let (mut best_k, mut best_rank) = (0usize, u32::MAX);
            for k in 0..=(b.targets.len() - 3) {
                let rank: u32 = (0..3)
                    .map(|d| {
                        byte_rarity_rank(b.targets[k + d], b.masks[k + d] != 0)
                            as u32
                    })
                    .sum();
                if rank <= best_rank {
                    (best_rank, best_k) = (rank, k);
                }
            }
            triple_idx[bi] = best_k;
            max_triple_idx = max_triple_idx.max(best_k);
            for d in 0..3 {
                let (m, t) = (b.masks[best_k + d], b.targets[best_k + d]);
                bank[d][0][(t & 0x0f) as usize] |= bit;
                bank[d][1][(t >> 4) as usize] |= bit;
                bank[d][1][((t ^ m) >> 4) as usize] |= bit;
            }
        }
        Self {
            triple_idx,
            max_triple_idx,
            max_branch_len,
            has_bank_b: branches.len() > 8,
            luts,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct MultiAltCaseFoldPrefilter {
    branches: Box<[SingleCaseFoldPrefilter]>,
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    teddy: TeddyLut,
    min_branch_len: usize,
    exotics: ExoticFolds,
    /// The regex is nothing but these branches, so every hit is a match.
    is_whole_regex: bool,
}

#[derive(Clone, Debug)]
pub(crate) enum Avx512CaseFoldPrefilter {
    Single(SingleCaseFoldPrefilter),
    MultiAlt(Box<MultiAltCaseFoldPrefilter>),
}

impl Avx512CaseFoldPrefilter {
    pub(crate) fn from_hir(
        hir: &Hir,
        has_line_term: bool,
        force_even_if_exact: bool,
    ) -> Option<Self> {
        if !has_line_term {
            return None;
        }
        let tier = detect_simd_tier();
        if tier == SimdTier::Scalar {
            return None;
        }
        if !force_even_if_exact
            && let Some(m) = MultiAltCaseFoldPrefilter::from_exact(hir, tier)
        {
            return Some(Self::MultiAlt(Box::new(m)));
        }
        let opt_single = SingleCaseFoldPrefilter::from_hir(
            hir,
            force_even_if_exact,
            2,
            tier,
        );
        let mut best_alt: Option<(u32, MultiAltCaseFoldPrefilter)> = None;
        if tier.has_teddy() {
            collect_best_mandatory_alt(
                hir,
                force_even_if_exact,
                tier,
                &mut best_alt,
            );
        }

        match (opt_single, best_alt) {
            (Some(s), Some((alt_sc, m)))
                if alt_sc > s.selectivity_score + 64 =>
            {
                Some(Self::MultiAlt(Box::new(m)))
            }
            (Some(s), _) => Some(Self::Single(s)),
            (None, Some((_, m))) => Some(Self::MultiAlt(Box::new(m))),
            (None, None) => None,
        }
    }

    /// Returns a position in a line at or before the first one that matches.
    #[inline]
    pub(crate) fn find_candidate(&self, haystack: &[u8]) -> Option<usize> {
        match *self {
            Self::Single(ref s) => s.find_candidate(haystack),
            Self::MultiAlt(ref m) => m.find_candidate(haystack),
        }
    }

    /// Whether every candidate is the start of a match, and not just a line
    /// to check.
    #[inline]
    pub(crate) fn is_whole_regex(&self) -> bool {
        matches!(*self, Self::MultiAlt(ref m) if m.is_whole_regex)
    }

    /// Whether the pattern has no case folding, which leaves the regex engine
    /// able to use its own literal optimizations.
    pub(crate) fn is_exact(&self) -> bool {
        match *self {
            Self::Single(ref s) => s.is_exact(),
            Self::MultiAlt(ref m) => m.branches.iter().all(|b| b.is_exact()),
        }
    }
}

/// The branches of a regex that is a single alternation, give or take groups
/// and word boundaries around it, and whether it has none of the latter.
fn sole_alternation(hir: &Hir) -> Option<(&[Hir], bool)> {
    match *peel_captures(hir).kind() {
        HirKind::Alternation(ref subs) => Some((subs, true)),
        HirKind::Concat(ref subs) => {
            let mut rest = subs.iter().filter(|s| {
                !matches!(*s.kind(), HirKind::Look(look)
                    if LookSet::singleton(look).contains_word())
            });
            let (subs, _) = sole_alternation(rest.next()?)?;
            rest.next().is_none().then_some((subs, false))
        }
        _ => None,
    }
}

fn collect_best_mandatory_alt(
    hir: &Hir,
    force_even_if_exact: bool,
    tier: SimdTier,
    best: &mut Option<(u32, MultiAltCaseFoldPrefilter)>,
) {
    match *hir.kind() {
        HirKind::Capture(hir::Capture { ref sub, .. }) => {
            collect_best_mandatory_alt(sub, force_even_if_exact, tier, best);
        }
        HirKind::Concat(ref subs) => {
            for sub in subs {
                collect_best_mandatory_alt(
                    sub,
                    force_even_if_exact,
                    tier,
                    best,
                );
            }
        }
        HirKind::Repetition(ref rep) if rep.min >= 1 => {
            collect_best_mandatory_alt(
                &rep.sub,
                force_even_if_exact,
                tier,
                best,
            );
        }
        HirKind::Alternation(ref subs) => {
            if let Some((sc, pf)) = MultiAltCaseFoldPrefilter::from_subs(
                subs,
                force_even_if_exact,
                tier,
            ) && best.as_ref().is_none_or(|(cur_sc, _)| sc > *cur_sc)
            {
                *best = Some((sc, pf));
            }
        }
        _ => {}
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! step_windows {
    ($lanes:expr, $mask_ty:ty, $max_off:expr, |$off:ident| $tail_ok:expr, |$base:ident, $flt:ident| $body:block) => {{
        let max_off = $max_off;
        let mut $off = 0usize;
        while $off + $lanes <= max_off {
            {
                let ($base, $flt): (usize, $mask_ty) = ($off, !0);
                $body
            }
            {
                let ($base, $flt): (usize, $mask_ty) = ($off + $lanes, !0);
                $body
            }
            $off += 2 * $lanes;
        }
        while $off <= max_off {
            {
                let ($base, $flt): (usize, $mask_ty) = ($off, !0);
                $body
            }
            $off += $lanes;
        }
        let overlap = $off - max_off;
        if ($tail_ok) && overlap < $lanes {
            debug_assert!(overlap > 0);
            let ($base, $flt): (usize, $mask_ty) =
                (max_off, (!0 as $mask_ty) << overlap);
            $body
        }
        None
    }};
}

/// Calls the instance of a kernel that looks for as many `ExoticFolds` as the
/// prefilter has, so that most patterns do not pay for any.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! by_folds {
    ($self:ident.$kernel:ident$(::<$bank:literal>)?($haystack:expr)) => {
        match $self.exotics.count() {
            0 => $self.$kernel::<0 $(, $bank)?>($haystack),
            1 => $self.$kernel::<1 $(, $bank)?>($haystack),
            _ => $self.$kernel::<2 $(, $bank)?>($haystack),
        }
    };
}

/// Likewise for the second bank of a Teddy kernel, which only more than eight
/// branches need. Its tables would take the registers that the first one's
/// have to stay in.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! by_folds_and_banks {
    ($self:ident.$kernel:ident($haystack:expr)) => {
        if $self.teddy.has_bank_b {
            by_folds!($self.$kernel::<true>($haystack))
        } else {
            by_folds!($self.$kernel::<false>($haystack))
        }
    };
}

/// NEON stand-ins for the x86 intrinsics the shared kernels expect.
#[cfg(target_arch = "aarch64")]
mod neon {
    use core::arch::aarch64::{self as a, uint8x16_t};

    #[target_feature(enable = "neon")]
    pub(super) fn zero() -> uint8x16_t {
        a::vdupq_n_u8(0)
    }

    #[target_feature(enable = "neon")]
    pub(super) fn set1(b: i8) -> uint8x16_t {
        a::vdupq_n_u8(b as u8)
    }

    /// One bit per non-zero byte lane, like x86 `movemask`; the horizontal max
    /// keeps the common all-miss case to a single reduction.
    #[target_feature(enable = "neon")]
    pub(super) fn movemask(v: uint8x16_t) -> u16 {
        const BITS: [u8; 16] =
            [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
        if a::vmaxvq_u8(v) == 0 {
            return 0;
        }
        // SAFETY: `BITS` is 16 readable bytes.
        let bits = a::vandq_u8(a::vtstq_u8(v, v), unsafe {
            a::vld1q_u8(BITS.as_ptr())
        });
        u16::from(a::vaddv_u8(a::vget_low_u8(bits)))
            | (u16::from(a::vaddv_u8(a::vget_high_u8(bits))) << 8)
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! impl_teddy_kernel {
    (
        $fn_name:ident, $arch:ident, [$($feat:literal),+], $lanes:expr, $vec_ty:ty, $mask_ty:ty,
        |$lp:ident| $lut_load:expr, $setzero:path, $set1:path, $loadu:path, $storeu:path,
        $and:ident, $or:ident, $srli:ident, $shuf:ident,
        |$hits:ident, $zero:ident| $nonzero_mask:expr,
        |$c1:ident, $l1:ident, $c2:ident, $l2:ident| $pair_mask:expr
    ) => {
        #[target_feature($(enable = $feat),+)]
        #[allow(unsafe_op_in_unsafe_fn)]
        unsafe fn $fn_name<const FOLDS: usize, const BANK_B: bool>(
            &self,
            haystack: &[u8],
        ) -> Option<usize> {
            use core::arch::$arch::*;

            let ($zero, mask_0f): ($vec_ty, _) = ($setzero(), $set1(0x0f));
            let luts = &self.teddy.luts;
            let exotics = self.exotics;
            let [[s0, s1], [k0, k1]] = exotics.lead_pairs();
            let (s0, s1) = ($set1(s0 as i8), $set1(s1 as i8));
            let (k0, k1) = ($set1(k0 as i8), $set1(k1 as i8));
            macro_rules! lut {
                ($b:expr, $p:expr, $hl:expr) => {{
                    let $lp = luts[$b][$p][$hl].as_ptr();
                    $lut_load
                }};
            }
            let (ta0l, ta0h, ta1l, ta1h, ta2l) = (
                lut!(0, 0, 0), lut!(0, 0, 1), lut!(0, 1, 0),
                lut!(0, 1, 1), lut!(0, 2, 0),
            );
            let (tb0l, tb0h, tb1l, tb1h, tb2l) = if BANK_B {
                (
                    lut!(1, 0, 0), lut!(1, 0, 1), lut!(1, 1, 0),
                    lut!(1, 1, 1), lut!(1, 2, 0),
                )
            } else {
                ($zero, $zero, $zero, $zero, $zero)
            };
            macro_rules! eval_bank {
                ($v0l:ident, $v0h:ident, $v1l:ident, $v1h:ident, $v2l:ident,
                 $t0l:ident, $t0h:ident, $t1l:ident, $t1h:ident, $t2l:ident) => {{
                    let m0 = $and($shuf($t0l, $v0l), $shuf($t0h, $v0h));
                    let m1 = $and($shuf($t1l, $v1l), $shuf($t1h, $v1h));
                    $and($and(m0, m1), $shuf($t2l, $v2l))
                }};
            }

            // The branches that may have their probed triple at each byte of the
            // window at `base`, one bit each, and where an exotic fold may start.
            macro_rules! probe {
                ($base:expr) => {{
                    let p = haystack.as_ptr().add($base);
                    let (v0, v1, v2) = ($loadu(p.cast()), $loadu(p.add(1).cast()), $loadu(p.add(2).cast()));
                    let mut leads: $mask_ty = 0;
                    if FOLDS > 0 {
                        let ($c1, $l1, $c2, $l2) = (v0, s0, v1, s1);
                        leads = $pair_mask;
                        if FOLDS > 1 {
                            let ($c1, $l1, $c2, $l2) = (v0, k0, v1, k1);
                            leads |= $pair_mask;
                        }
                    }
                    let (v0l, v0h) = ($and(v0, mask_0f), $and($srli(v0, 4), mask_0f));
                    let (v1l, v1h) = ($and(v1, mask_0f), $and($srli(v1, 4), mask_0f));
                    let v2l = $and(v2, mask_0f);
                    let hits_a = eval_bank!(v0l, v0h, v1l, v1h, v2l, ta0l, ta0h, ta1l, ta1h, ta2l);
                    let hits_b = if BANK_B {
                        eval_bank!(v0l, v0h, v1l, v1h, v2l, tb0l, tb0h, tb1l, tb1h, tb2l)
                    } else {
                        $zero
                    };
                    (hits_a, hits_b, leads)
                }};
            }
            // Returns from the kernel if anything the probe saw is a hit.
            macro_rules! check {
                ($base:expr, $probed:expr, $filter:expr) => {{
                    let (base, (hits_a, hits_b, leads)) = ($base, $probed);
                    let $hits = $or(hits_a, hits_b);
                    let m: $mask_ty = $nonzero_mask & $filter;
                    let exotic_at = if leads != 0 {
                        exotics.first_of(haystack, base, leads as u64)
                    } else {
                        usize::MAX
                    };
                    if m != 0 {
                        let mut lanes_a = [0u8; $lanes];
                        $storeu(lanes_a.as_mut_ptr().cast(), hits_a);
                        let cand = if BANK_B {
                            let mut lanes_b = [0u8; $lanes];
                            $storeu(lanes_b.as_mut_ptr().cast(), hits_b);
                            self.verify_teddy_hits(haystack, base, &lanes_a, Some(&lanes_b), m as u64)
                        } else {
                            self.verify_teddy_hits(haystack, base, &lanes_a, None, m as u64)
                        };
                        if let Some(hit) = cand {
                            return Some(hit.min(exotic_at));
                        }
                    }
                    // A branch that starts before `exotic_at` but was not seen
                    // yet ends past this window, so it is on the same line.
                    if exotic_at != usize::MAX {
                        return Some(exotic_at);
                    }
                }};
            }

            let max_off = haystack.len() - ($lanes + 2);
            let mut off = 0usize;
            // One test and branch covers two windows, as most have no hit.
            while off + $lanes <= max_off {
                let (lo, hi) = (probe!(off), probe!(off + $lanes));
                let $hits = $or($or(lo.0, hi.0), $or(lo.1, hi.1));
                if ($nonzero_mask | lo.2 | hi.2) != 0 {
                    check!(off, lo, !0);
                    check!(off + $lanes, hi, !0);
                }
                off += 2 * $lanes;
            }
            if off <= max_off {
                check!(off, probe!(off), !0);
                off += $lanes;
            }
            let overlap = off - max_off;
            if overlap < $lanes {
                check!(max_off, probe!(max_off), (!0 as $mask_ty) << overlap);
            }
            None
        }
    };
}

impl MultiAltCaseFoldPrefilter {
    /// A prefilter for an alternation of case sensitive literals. The regex
    /// engine has one of its own for those, which looks at the first bytes of
    /// each instead of its rarest. That only loses while most hits do match,
    /// which rules out line anchors, and branches that are more than a literal.
    fn from_exact(hir: &Hir, tier: SimdTier) -> Option<Self> {
        let (subs, is_bare) = sole_alternation(hir)?;
        if !tier.has_fast_exact_teddy(subs.len()) {
            return None;
        }
        let (_, mut pf) = Self::from_subs(subs, true, tier)?;
        let is_literal = |(sub, b): (&Hir, &SingleCaseFoldPrefilter)| {
            matches!(
                *peel_captures(sub).kind(),
                HirKind::Literal(ref lit) if lit.0 == b.targets
            )
        };
        pf.is_whole_regex = is_bare;
        subs.iter().zip(&pf.branches).all(is_literal).then_some(pf)
    }

    fn from_subs(
        subs: &[Hir],
        force_even_if_exact: bool,
        tier: SimdTier,
    ) -> Option<(u32, Self)> {
        if !(2..=16).contains(&subs.len()) {
            return None;
        }
        let mut branches = Vec::with_capacity(subs.len());
        let (mut any_fold, mut min_branch_len, mut min_sc) =
            (false, usize::MAX, u32::MAX);
        let mut exotics = ExoticFolds::default();
        for sub in subs {
            let b = SingleCaseFoldPrefilter::from_hir(sub, true, 3, tier)?;
            any_fold |= b.masks.iter().any(|&m| m != 0);
            min_branch_len = min_branch_len.min(b.targets.len());
            min_sc = min_sc.min(b.selectivity_score);
            exotics = exotics.union(b.exotics);
            branches.push(b);
        }
        if !any_fold && !force_even_if_exact {
            return None;
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        let teddy = TeddyLut::from_branches(&branches);
        Some((
            min_sc.saturating_sub((subs.len() as u32) * 18),
            Self {
                branches: branches.into_boxed_slice(),
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                teddy,
                min_branch_len,
                exotics,
                is_whole_regex: false,
            },
        ))
    }

    // Without any kernels, the match below always returns.
    #[cfg_attr(
        not(any(target_arch = "x86_64", target_arch = "aarch64")),
        allow(unreachable_code)
    )]
    #[inline]
    fn find_candidate(&self, haystack: &[u8]) -> Option<usize> {
        if haystack.len() < self.min_branch_len {
            return None;
        }
        // SAFETY: the tier was detected on this CPU, and every tier implies
        // the features of the narrower kernels it falls back to.
        let hit: Option<usize> = match self.branches[0].simd_tier {
            #[cfg(target_arch = "x86_64")]
            SimdTier::Avx512 if haystack.len() >= 66 => unsafe {
                by_folds_and_banks!(self.find_avx512_teddy(haystack))
            },
            #[cfg(target_arch = "x86_64")]
            SimdTier::Avx512 | SimdTier::Avx2 if haystack.len() >= 34 => unsafe {
                by_folds_and_banks!(self.find_avx2_teddy(haystack))
            },
            #[cfg(target_arch = "x86_64")]
            SimdTier::Avx512 | SimdTier::Avx2 | SimdTier::Ssse3
                if haystack.len() >= 18 =>
            unsafe { by_folds_and_banks!(self.find_ssse3_teddy(haystack)) },
            #[cfg(target_arch = "aarch64")]
            SimdTier::Neon if haystack.len() >= 18 => unsafe {
                by_folds_and_banks!(self.find_neon_teddy(haystack))
            },
            _ => {
                let hit = self.find_scalar(haystack);
                let end = hit.unwrap_or(haystack.len());
                return self.exotics.first_in(haystack, 0..end).or(hit);
            }
        };
        // The kernels check every byte that a branch's first probe can be at,
        // which leaves out the last two.
        hit.or_else(|| {
            let len = haystack.len();
            self.exotics.first_in(haystack, len - 2..len)
        })
    }

    #[inline]
    fn find_scalar(&self, haystack: &[u8]) -> Option<usize> {
        let mut best: Option<usize> = None;
        for b in self.branches.iter() {
            let slice = best.map_or(haystack, |cur| {
                &haystack[..(cur + b.targets.len()).min(haystack.len())]
            });
            if let Some(pos) = b.find_scalar(slice) {
                best = Some(best.map_or(pos, |cur| cur.min(pos)));
            }
        }
        best
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[inline(always)]
    fn verify_teddy_hits(
        &self,
        haystack: &[u8],
        base: usize,
        lanes_a: &[u8],
        lanes_b: Option<&[u8]>,
        mut mask: u64,
    ) -> Option<usize> {
        let mut best: Option<usize> = None;
        while mask != 0 {
            let k = mask.trailing_zeros() as usize;
            let hi = lanes_b.map_or(0u16, |b| (b[k] as u16) << 8);
            let mut bbits = (lanes_a[k] as u16) | hi;
            while bbits != 0 {
                let bi = bbits.trailing_zeros() as usize;
                if let Some(cand) =
                    (base + k).checked_sub(self.teddy.triple_idx[bi])
                    && best.is_none_or(|cur| cand < cur)
                    && self.branches[bi].verify_at(haystack, cand)
                {
                    best = Some(cand);
                }
                bbits &= bbits - 1;
            }
            mask &= mask - 1;
        }
        // A branch starting before `hit` is still unseen only if its probed triple lies past the
        // lanes checked so far, so it cannot start more than `max_triple_idx` before their end.
        let start =
            (base + lanes_a.len()).saturating_sub(self.teddy.max_triple_idx);
        if let Some(hit) = best
            && start < hit
        {
            let lim = (hit + self.teddy.max_branch_len).min(haystack.len());
            if let Some(earlier) = self.find_scalar(&haystack[start..lim]) {
                return Some((start + earlier).min(hit));
            }
        }
        best
    }

    #[cfg(target_arch = "x86_64")]
    impl_teddy_kernel!(
        find_avx512_teddy,
        x86_64,
        ["avx512f", "avx512bw"],
        64,
        __m512i,
        u64,
        |p| _mm512_broadcast_i32x4(_mm_loadu_si128(p.cast())),
        _mm512_setzero_si512,
        _mm512_set1_epi8,
        _mm512_loadu_si512,
        _mm512_storeu_si512,
        _mm512_and_si512,
        _mm512_or_si512,
        _mm512_srli_epi16,
        _mm512_shuffle_epi8,
        |h, _z| _mm512_test_epi8_mask(h, h),
        |a, x, b, y| _mm512_cmpeq_epi8_mask(a, x)
            & _mm512_cmpeq_epi8_mask(b, y)
    );

    #[cfg(target_arch = "x86_64")]
    impl_teddy_kernel!(
        find_avx2_teddy,
        x86_64,
        ["avx2"],
        32,
        __m256i,
        u32,
        |p| _mm256_broadcastsi128_si256(_mm_loadu_si128(p.cast())),
        _mm256_setzero_si256,
        _mm256_set1_epi8,
        _mm256_loadu_si256,
        _mm256_storeu_si256,
        _mm256_and_si256,
        _mm256_or_si256,
        _mm256_srli_epi16,
        _mm256_shuffle_epi8,
        |h, z| (!_mm256_movemask_epi8(_mm256_cmpeq_epi8(h, z))) as u32,
        |a, x, b, y| _mm256_movemask_epi8(_mm256_and_si256(
            _mm256_cmpeq_epi8(a, x),
            _mm256_cmpeq_epi8(b, y)
        )) as u32
    );

    #[cfg(target_arch = "x86_64")]
    impl_teddy_kernel!(
        find_ssse3_teddy,
        x86_64,
        ["ssse3"],
        16,
        __m128i,
        u16,
        |p| _mm_loadu_si128(p.cast()),
        _mm_setzero_si128,
        _mm_set1_epi8,
        _mm_loadu_si128,
        _mm_storeu_si128,
        _mm_and_si128,
        _mm_or_si128,
        _mm_srli_epi16,
        _mm_shuffle_epi8,
        |h, z| (!_mm_movemask_epi8(_mm_cmpeq_epi8(h, z))) as u16,
        |a, x, b, y| _mm_movemask_epi8(_mm_and_si128(
            _mm_cmpeq_epi8(a, x),
            _mm_cmpeq_epi8(b, y)
        )) as u16
    );

    #[cfg(target_arch = "aarch64")]
    impl_teddy_kernel!(
        find_neon_teddy,
        aarch64,
        ["neon"],
        16,
        uint8x16_t,
        u16,
        |p| vld1q_u8(p),
        neon::zero,
        neon::set1,
        vld1q_u8,
        vst1q_u8,
        vandq_u8,
        vorrq_u8,
        vshrq_n_u8,
        vqtbl1q_u8,
        |h, _z| neon::movemask(h),
        |a, x, b, y| neon::movemask(vandq_u8(vceqq_u8(a, x), vceqq_u8(b, y)))
    );
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! impl_single_kernel {
    (
        $fn_name:ident, $arch:ident, [$($feat:literal),+], $lanes:expr, $mask_ty:ty,
        $set1:path, $loadu:path, $or:path,
        |$c1:ident, $v1:ident, $c2:ident, $v2:ident| $pair_mask:expr,
        |$c3:ident, $v3:ident| $single_mask:expr
    ) => {
        #[target_feature($(enable = $feat),+)]
        #[allow(unsafe_op_in_unsafe_fn)]
        unsafe fn $fn_name<const FOLDS: usize>(&self, haystack: &[u8]) -> Option<usize> {
            use core::arch::$arch::*;

            let (start, hlen) = (haystack.as_ptr(), haystack.len());
            let (or1, v1) = ($set1(self.mask1 as i8), $set1(self.target1 as i8));
            let (or2, v2) = ($set1(self.mask2 as i8), $set1(self.target2 as i8));
            let (or3, v3) = ($set1(self.mask3 as i8), $set1(self.target3 as i8));
            let (idx1, idx2, idx3) = (self.idx1, self.idx2, self.idx3);
            let (has_third, need_verify) = (idx3 != idx2, self.targets.len() > 3);
            let exotics = self.exotics;
            let [[s0, s1], [k0, k1]] = exotics.lead_pairs();
            let (s0, s1) = ($set1(s0 as i8), $set1(s1 as i8));
            let (k0, k1) = ($set1(k0 as i8), $set1(k1 as i8));

            // Lead pairs are looked for this far into each window, so that both
            // bytes are within what the window's probes read. That skips the
            // first few; no run fits before one of those.
            let lead_idx = idx1.min(self.max_idx - 1);
            if let Some(at) = exotics.first_in(haystack, 0..lead_idx) {
                return Some(at);
            }
            step_windows!(
                $lanes, $mask_ty, hlen - self.min_simd_len($lanes),
                |off| hlen - off >= self.targets.len(),
                |base, mask_filter| {
                    let mut leads: $mask_ty = 0;
                    if FOLDS > 0 {
                        let p = start.add(base + lead_idx);
                        let (b0, b1) = ($loadu(p.cast()), $loadu(p.add(1).cast()));
                        let ($c1, $v1, $c2, $v2) = (b0, s0, b1, s1);
                        leads = $pair_mask;
                        if FOLDS > 1 {
                            let ($c1, $v1, $c2, $v2) = (b0, k0, b1, k1);
                            leads |= $pair_mask;
                        }
                    }
                    let ($c1, $v1) = ($or($loadu(start.add(base + idx1).cast()), or1), v1);
                    let ($c2, $v2) = ($or($loadu(start.add(base + idx2).cast()), or2), v2);
                    let mut m: $mask_ty = ($pair_mask) & mask_filter;
                    let exotic_at = if leads != 0 {
                        exotics.first_of(haystack, base + lead_idx, leads as u64)
                    } else {
                        usize::MAX
                    };
                    if m != 0 {
                        if has_third {
                            let ($c3, $v3) = ($or($loadu(start.add(base + idx3).cast()), or3), v3);
                            m &= $single_mask;
                        }
                        if !need_verify {
                            if m != 0 {
                                let cand = base + m.trailing_zeros() as usize;
                                return Some(cand.min(exotic_at));
                            }
                        } else {
                            while m != 0 {
                                let cand = base + m.trailing_zeros() as usize;
                                if self.verify_at(haystack, cand) {
                                    return Some(cand.min(exotic_at));
                                }
                                m &= m - 1;
                            }
                        }
                    }
                    // A run that starts before `exotic_at` but past this window
                    // spans it, so it is on the same line.
                    if exotic_at != usize::MAX {
                        return Some(exotic_at);
                    }
                }
            )
        }
    };
}

impl SingleCaseFoldPrefilter {
    fn from_hir(
        hir: &Hir,
        force_even_if_exact: bool,
        min_run_len: usize,
        simd_tier: SimdTier,
    ) -> Option<Self> {
        let (mut cur, mut best) = (Vec::new(), Vec::new());
        collect_mandatory_runs(hir, &mut cur, &mut best);
        if score_run(&cur) > score_run(&best) {
            best = cur;
        }
        let selectivity_score = score_run(&best);
        if selectivity_score == 0
            || best.len() < min_run_len
            || (!force_even_if_exact && !best.iter().any(|a| a.mask != 0))
        {
            return None;
        }

        let (mut idx1, mut rank1) = (0usize, u16::MAX);
        for (i, a) in best.iter().enumerate() {
            let r = byte_rarity_rank(a.target, a.mask != 0);
            if r <= rank1 {
                (rank1, idx1) = (r, i);
            }
        }
        let (mut idx2, mut best_pair) = (usize::from(idx1 == 0), i32::MIN);
        for (i, a) in best.iter().enumerate().filter(|&(i, _)| i != idx1) {
            let s = (i.abs_diff(idx1).min(16) as i32) * 4
                - byte_rarity_rank(a.target, a.mask != 0) as i32;
            if s > best_pair {
                (best_pair, idx2) = (s, i);
            }
        }
        let (mut idx3, mut rank3) = (idx2, u16::MAX);
        for (i, a) in
            best.iter().enumerate().filter(|&(i, _)| i != idx1 && i != idx2)
        {
            let r = byte_rarity_rank(a.target, a.mask != 0);
            if r <= rank3 {
                (rank3, idx3) = (r, i);
            }
        }

        Some(Self {
            masks: best.iter().map(|a| a.mask).collect(),
            targets: best.iter().map(|a| a.target).collect(),
            idx1,
            idx2,
            idx3,
            mask1: best[idx1].mask,
            target1: best[idx1].target,
            mask2: best[idx2].mask,
            target2: best[idx2].target,
            mask3: best[idx3].mask,
            target3: best[idx3].target,
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            max_idx: idx1.max(idx2).max(idx3),
            selectivity_score,
            simd_tier,
            exotics: ExoticFolds::of_run(&best),
        })
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[inline(always)]
    fn min_simd_len(&self, lanes: usize) -> usize {
        self.targets.len().max(self.max_idx + lanes)
    }

    // Without any kernels, the match below always returns.
    #[cfg_attr(
        not(any(target_arch = "x86_64", target_arch = "aarch64")),
        allow(unreachable_code)
    )]
    #[inline]
    pub(crate) fn find_candidate(&self, haystack: &[u8]) -> Option<usize> {
        if haystack.len() < self.targets.len() {
            return None;
        }
        // SAFETY: the tier was detected on this CPU, and every tier implies
        // the features of the narrower kernels it falls back to.
        let hit: Option<usize> = match self.simd_tier {
            #[cfg(target_arch = "x86_64")]
            SimdTier::Avx512 if haystack.len() >= self.min_simd_len(64) => unsafe {
                by_folds!(self.find_avx512(haystack))
            },
            #[cfg(target_arch = "x86_64")]
            SimdTier::Avx512 | SimdTier::Avx2
                if haystack.len() >= self.min_simd_len(32) =>
            unsafe { by_folds!(self.find_avx2(haystack)) },
            #[cfg(target_arch = "x86_64")]
            SimdTier::Avx512
            | SimdTier::Avx2
            | SimdTier::Ssse3
            | SimdTier::Sse2
                if haystack.len() >= self.min_simd_len(16) =>
            unsafe { by_folds!(self.find_sse2(haystack)) },
            #[cfg(target_arch = "aarch64")]
            SimdTier::Neon if haystack.len() >= self.min_simd_len(16) => unsafe {
                by_folds!(self.find_neon(haystack))
            },
            _ => {
                let hit = self.find_scalar(haystack);
                let end = hit.unwrap_or(haystack.len());
                return self.exotics.first_in(haystack, 0..end).or(hit);
            }
        };
        // The kernels stop once no run fits in what is left, or once the
        // vector at the run's last probe does.
        hit.or_else(|| {
            let len = haystack.len();
            self.exotics.first_in(haystack, len - self.targets.len()..len)
        })
    }

    #[inline]
    fn find_scalar(&self, haystack: &[u8]) -> Option<usize> {
        let limit = haystack.len().checked_sub(self.targets.len())?;
        let (idx1, m1, t1) = (self.idx1, self.mask1, self.target1);
        let (idx2, m2, t2) = (self.idx2, self.mask2, self.target2);
        let (idx3, m3, t3) = (self.idx3, self.mask3, self.target3);
        let (has_third, need_verify) = (idx3 != idx2, self.targets.len() > 3);
        (0..=limit).find(|&pos| {
            (haystack[pos + idx1] | m1) == t1
                && (haystack[pos + idx2] | m2) == t2
                && (!has_third || (haystack[pos + idx3] | m3) == t3)
                && (!need_verify || self.verify_at(haystack, pos))
        })
    }

    fn is_exact(&self) -> bool {
        self.masks.iter().all(|&m| m == 0)
    }

    #[inline(always)]
    fn verify_at(&self, haystack: &[u8], pos: usize) -> bool {
        let (masks, targets) = (&*self.masks, &*self.targets);
        let Some(slice) = haystack.get(pos..pos + targets.len()) else {
            return false;
        };
        (0..targets.len()).all(|i| (slice[i] | masks[i]) == targets[i])
    }

    #[cfg(target_arch = "x86_64")]
    impl_single_kernel!(
        find_avx512,
        x86_64,
        ["avx512f", "avx512bw"],
        64,
        u64,
        _mm512_set1_epi8,
        _mm512_loadu_si512,
        _mm512_or_si512,
        |c1, v1, c2, v2| _mm512_cmpeq_epi8_mask(c1, v1)
            & _mm512_cmpeq_epi8_mask(c2, v2),
        |c3, v3| _mm512_cmpeq_epi8_mask(c3, v3)
    );

    #[cfg(target_arch = "x86_64")]
    impl_single_kernel!(
        find_avx2,
        x86_64,
        ["avx2"],
        32,
        u32,
        _mm256_set1_epi8,
        _mm256_loadu_si256,
        _mm256_or_si256,
        |c1, v1, c2, v2| _mm256_movemask_epi8(_mm256_and_si256(
            _mm256_cmpeq_epi8(c1, v1),
            _mm256_cmpeq_epi8(c2, v2)
        )) as u32,
        |c3, v3| _mm256_movemask_epi8(_mm256_cmpeq_epi8(c3, v3)) as u32
    );

    #[cfg(target_arch = "x86_64")]
    impl_single_kernel!(
        find_sse2,
        x86_64,
        ["sse2"],
        16,
        u16,
        _mm_set1_epi8,
        _mm_loadu_si128,
        _mm_or_si128,
        |c1, v1, c2, v2| _mm_movemask_epi8(_mm_and_si128(
            _mm_cmpeq_epi8(c1, v1),
            _mm_cmpeq_epi8(c2, v2)
        )) as u16,
        |c3, v3| _mm_movemask_epi8(_mm_cmpeq_epi8(c3, v3)) as u16
    );

    #[cfg(target_arch = "aarch64")]
    impl_single_kernel!(
        find_neon,
        aarch64,
        ["neon"],
        16,
        u16,
        neon::set1,
        vld1q_u8,
        vorrq_u8,
        |c1, v1, c2, v2| neon::movemask(vandq_u8(
            vceqq_u8(c1, v1),
            vceqq_u8(c2, v2)
        )),
        |c3, v3| neon::movemask(vceqq_u8(c3, v3))
    );
}

/// Sound ASCII-lowercased boolean trigram query extracted from a regex `Hir`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrigramPlan {
    /// Unconstrained: any file might match (index must not prune).
    All,
    /// Single required ASCII-lowercased 3-byte trigram.
    Tri([u8; 3]),
    /// Same-chunk conjunction (`<= 64 B` contiguous span).
    And(Vec<TrigramPlan>),
    /// File-level conjunction (across `.*`, `\n`, or `> 64 B` spans).
    FileAnd(Vec<TrigramPlan>),
    /// Disjunction: at least one child plan must be satisfied.
    Or(Vec<TrigramPlan>),
}

const MAX_PLAN_NODES: usize = 256;
const MAX_ALT_BRANCHES: usize = 64;
const MAX_ATOM_VARIANTS: usize = 8;
const MAX_WINDOW_COMBOS: usize = 16;
const MAX_CHAIN_WINDOW_BYTES: usize = 64;

impl TrigramPlan {
    /// Returns true if this plan carries at least one pruning constraint.
    pub fn is_selective(&self) -> bool {
        !matches!(self, Self::All)
    }

    /// Returns true if this plan or any descendant uses file-level conjunction.
    pub fn has_file_and(&self) -> bool {
        match self {
            Self::All | Self::Tri(_) => false,
            Self::FileAnd(_) => true,
            Self::And(subs) | Self::Or(subs) => {
                subs.iter().any(Self::has_file_and)
            }
        }
    }

    /// Extract a sound `TrigramPlan` from `hir`.
    pub fn from_hir(hir: &Hir) -> Self {
        let mut budget = MAX_PLAN_NODES;
        extract_trigram_plan(hir, &mut budget)
    }

    /// Deduplicated same-chunk conjunction (`All` is identity).
    pub fn and(items: Vec<Self>) -> Self {
        Self::reduce(items, Self::And)
    }

    /// Deduplicated file-level conjunction (`All` is identity).
    pub fn file_and(items: Vec<Self>) -> Self {
        Self::reduce(items, Self::FileAnd)
    }

    /// Deduplicated disjunction (`All` absorbs the union).
    pub fn or(items: Vec<Self>) -> Self {
        Self::reduce(items, Self::Or)
    }

    /// Flattens nested nodes of `wrap`'s kind and drops duplicates; `All` is
    /// the identity of a conjunction and absorbs a disjunction.
    fn reduce(items: Vec<Self>, wrap: fn(Vec<Self>) -> Self) -> Self {
        let empty = wrap(Vec::new());
        let (kind, is_or) =
            (std::mem::discriminant(&empty), matches!(empty, Self::Or(_)));
        if is_or && items.is_empty() {
            return Self::All;
        }
        let mut flat = Vec::new();
        for item in items {
            let same_kind = std::mem::discriminant(&item) == kind;
            let subs = match item {
                Self::And(subs) | Self::FileAnd(subs) | Self::Or(subs)
                    if same_kind =>
                {
                    subs
                }
                other => vec![other],
            };
            for sub in subs {
                match sub {
                    Self::All if is_or => return Self::All,
                    Self::All => {}
                    sub if !flat.contains(&sub) => flat.push(sub),
                    _ => {}
                }
            }
        }
        match flat.len() {
            0 => Self::All,
            1 => flat.pop().unwrap(),
            _ => wrap(flat),
        }
    }

    fn from_lower_run(run: &[u8], budget: &mut usize) -> Self {
        let (mut segs, mut start) = (Vec::new(), 0usize);
        while start + 3 <= run.len() && *budget > 0 {
            let win =
                &run[start..(start + MAX_CHAIN_WINDOW_BYTES).min(run.len())];
            let n_win = win.len() - 2;
            let take = (*budget).min(n_win);
            let mut tris = Vec::with_capacity(take);
            for k in 0..take {
                if *budget == 0 {
                    break;
                }
                let idx = if take >= n_win {
                    k
                } else if take == 1 {
                    n_win / 2
                } else {
                    k * (n_win - 1) / (take - 1)
                };
                let t = Self::Tri([win[idx], win[idx + 1], win[idx + 2]]);
                if !tris.contains(&t) {
                    *budget -= 1;
                    tris.push(t);
                }
            }
            let p = Self::and(tris);
            if p.is_selective() {
                segs.push(p);
            }
            if start + win.len() == run.len() {
                break;
            }
            start = (start + win.len()).saturating_sub(2);
        }
        Self::file_and(segs)
    }
}

/// Lowercased byte-string alternatives for one position of an atom chain.
type Atom = Vec<Vec<u8>>;

fn atom_width(atom: &Atom) -> usize {
    atom.iter().map(Vec::len).max().unwrap_or(0)
}

/// Appends `seq` to `out` unless an identical alternative is already present.
/// Returns false when the alternative budget is exhausted.
#[inline]
fn push_unique_bounded(out: &mut Atom, seq: Vec<u8>) -> bool {
    if out.contains(&seq) {
        return true;
    }
    if out.len() >= MAX_ATOM_VARIANTS {
        return false;
    }
    out.push(seq);
    true
}

fn cartesian_concat(
    lhs: &[Vec<u8>],
    rhs: &[Vec<u8>],
    max_combos: usize,
    max_len: usize,
) -> Option<Atom> {
    if lhs.len() * rhs.len() > max_combos {
        return None;
    }
    let mut out = Vec::with_capacity(lhs.len() * rhs.len());
    for p in lhs {
        for s in rhs {
            if p.len() + s.len() > max_len {
                return None;
            }
            let m = [&p[..], &s[..]].concat();
            if !out.contains(&m) {
                out.push(m);
            }
        }
    }
    Some(out)
}

fn class_lower_variants(hir: &Hir) -> Option<Atom> {
    let HirKind::Class(ref cls) = *hir.kind() else { return None };
    let mut out = Vec::new();
    let ok = for_each_class_elem(cls, |bytes, span_exceeds_8| {
        !span_exceeds_8
            && !bytes.iter().any(|&b| matches!(b, b'\n' | b'\r' | 0))
            && bytes.len() <= 4
            && push_unique_bounded(&mut out, bytes.to_ascii_lowercase())
    });
    (ok && !out.is_empty()).then_some(out)
}

fn exact_sub_variants(hir: &Hir, depth: usize) -> Option<Atom> {
    if depth > 4 {
        return None;
    }
    let cur = peel_captures(hir);
    match *cur.kind() {
        HirKind::Literal(hir::Literal(ref bytes)) => (!bytes.is_empty()
            && bytes.len() <= 16
            && !bytes.iter().any(|&b| matches!(b, b'\n' | b'\r' | 0)))
        .then(|| vec![bytes.to_ascii_lowercase()]),
        HirKind::Class(_) => class_lower_variants(cur),
        HirKind::Concat(ref subs) if !subs.is_empty() && subs.len() <= 12 => {
            let mut acc = vec![Vec::new()];
            for sub in subs {
                let inner = peel_captures(sub);
                if !matches!(*inner.kind(), HirKind::Empty) {
                    acc = cartesian_concat(
                        &acc,
                        &exact_sub_variants(inner, depth + 1)?,
                        MAX_ATOM_VARIANTS,
                        16,
                    )?;
                }
            }
            (!acc.is_empty() && acc.iter().all(|s| !s.is_empty()))
                .then_some(acc)
        }
        HirKind::Alternation(ref subs)
            if !subs.is_empty() && subs.len() <= MAX_ATOM_VARIANTS =>
        {
            let mut out = Vec::new();
            for sub in subs {
                for v in exact_sub_variants(sub, depth + 1)? {
                    if !push_unique_bounded(&mut out, v) {
                        return None;
                    }
                }
            }
            (!out.is_empty()).then_some(out)
        }
        _ => None,
    }
}

fn plan_from_atom_window(chain: &[Atom], budget: &mut usize) -> TrigramPlan {
    let mut parts = Vec::new();
    for i in 0..chain.len() {
        if *budget == 0 {
            break;
        }
        let (mut combos, mut j) = (chain[i].clone(), i + 1);
        while combos.iter().any(|c| c.len() < 3) && j < chain.len() {
            let Some(merged) = cartesian_concat(
                &combos,
                &chain[j],
                MAX_WINDOW_COMBOS,
                MAX_CHAIN_WINDOW_BYTES,
            ) else {
                break;
            };
            combos = merged;
            j += 1;
        }
        if combos.iter().all(|c| c.len() >= 3) && *budget >= combos.len() {
            let branches = combos
                .iter()
                .map(|s| {
                    let first = TrigramPlan::Tri([s[0], s[1], s[2]]);
                    if s.len() == 3 {
                        first
                    } else {
                        let n = s.len();
                        TrigramPlan::and(vec![
                            first,
                            TrigramPlan::Tri([s[n - 3], s[n - 2], s[n - 1]]),
                        ])
                    }
                })
                .collect();
            *budget -= combos.len();
            let win = TrigramPlan::or(branches);
            if win.is_selective() {
                parts.push(win);
            }
        }
    }
    TrigramPlan::and(parts)
}

fn overlap_tail_count(prefix: &[Atom], next_width: usize) -> (usize, usize) {
    let (mut count, mut bytes) = (0usize, 0usize);
    for prev in prefix.iter().rev().take(2) {
        let pw = atom_width(prev);
        if bytes + pw + next_width <= MAX_CHAIN_WINDOW_BYTES {
            bytes += pw;
            count += 1;
        } else {
            break;
        }
    }
    (count, bytes)
}

fn plan_from_atom_chain(chain: &[Atom], budget: &mut usize) -> TrigramPlan {
    let (mut file_parts, mut start) = (Vec::new(), 0usize);
    while start < chain.len() && *budget > 0 {
        let (mut end, mut span) = (start, 0usize);
        while end < chain.len() {
            let w = atom_width(&chain[end]);
            if end > start && span + w > MAX_CHAIN_WINDOW_BYTES {
                break;
            }
            span += w;
            end += 1;
        }
        let p = plan_from_atom_window(&chain[start..end], budget);
        if p.is_selective() {
            file_parts.push(p);
        }
        if end >= chain.len() {
            break;
        }
        let (keep, _) = overlap_tail_count(
            &chain[start + 1..end],
            atom_width(&chain[end]),
        );
        start = (end - keep).max(start + 1);
    }
    TrigramPlan::file_and(file_parts)
}

fn extract_trigram_plan(hir: &Hir, budget: &mut usize) -> TrigramPlan {
    if *budget == 0 {
        return TrigramPlan::All;
    }
    let push_if_sel = |parts: &mut Vec<TrigramPlan>, p: TrigramPlan| {
        if p.is_selective() {
            parts.push(p);
        }
    };
    match *hir.kind() {
        HirKind::Empty | HirKind::Look(_) => TrigramPlan::All,
        HirKind::Class(_) => class_lower_variants(hir)
            .map_or(TrigramPlan::All, |v| plan_from_atom_chain(&[v], budget)),
        HirKind::Literal(hir::Literal(ref bytes)) => {
            let (mut parts, mut run) = (Vec::new(), Vec::new());
            for &b in bytes {
                if matches!(b, b'\n' | b'\r' | 0) {
                    push_if_sel(
                        &mut parts,
                        TrigramPlan::from_lower_run(&run, budget),
                    );
                    run.clear();
                } else {
                    run.push(b.to_ascii_lowercase());
                }
            }
            push_if_sel(&mut parts, TrigramPlan::from_lower_run(&run, budget));
            TrigramPlan::file_and(parts)
        }
        HirKind::Capture(hir::Capture { ref sub, .. }) => {
            extract_trigram_plan(sub, budget)
        }
        HirKind::Repetition(ref rep) if rep.min > 0 => {
            extract_trigram_plan(&rep.sub, budget)
        }
        HirKind::Repetition(_) => TrigramPlan::All,
        HirKind::Concat(ref subs) => {
            let (mut parts, mut chain, mut chain_bytes) =
                (Vec::new(), Vec::<Atom>::new(), 0usize);
            let flush = |chain: &mut Vec<Atom>,
                         cb: &mut usize,
                         parts: &mut Vec<TrigramPlan>,
                         b: &mut usize| {
                push_if_sel(parts, plan_from_atom_chain(chain, b));
                chain.clear();
                *cb = 0;
            };
            let push_atom = |atom: Atom,
                             chain: &mut Vec<Atom>,
                             cb: &mut usize,
                             parts: &mut Vec<TrigramPlan>,
                             b: &mut usize| {
                let aw = atom_width(&atom);
                if !chain.is_empty() && *cb + aw > MAX_CHAIN_WINDOW_BYTES {
                    let (keep_n, keep_b) = overlap_tail_count(chain, aw);
                    let keep = chain[chain.len() - keep_n..].to_vec();
                    push_if_sel(parts, plan_from_atom_chain(chain, b));
                    (*chain, *cb) = (keep, keep_b);
                }
                *cb += aw;
                chain.push(atom);
            };

            for sub in subs {
                let inner = peel_captures(sub);
                match *inner.kind() {
                    HirKind::Literal(hir::Literal(ref bytes)) => {
                        for &byte in bytes {
                            if matches!(byte, b'\n' | b'\r' | 0) {
                                flush(
                                    &mut chain,
                                    &mut chain_bytes,
                                    &mut parts,
                                    budget,
                                );
                            } else {
                                push_atom(
                                    vec![vec![byte.to_ascii_lowercase()]],
                                    &mut chain,
                                    &mut chain_bytes,
                                    &mut parts,
                                    budget,
                                );
                            }
                        }
                    }
                    HirKind::Empty => {}
                    _ if let Some(vars) = exact_sub_variants(inner, 0) => {
                        push_atom(
                            vars,
                            &mut chain,
                            &mut chain_bytes,
                            &mut parts,
                            budget,
                        );
                    }
                    _ => {
                        flush(
                            &mut chain,
                            &mut chain_bytes,
                            &mut parts,
                            budget,
                        );
                        push_if_sel(
                            &mut parts,
                            extract_trigram_plan(inner, budget),
                        );
                    }
                }
            }
            flush(&mut chain, &mut chain_bytes, &mut parts, budget);
            TrigramPlan::file_and(parts)
        }
        HirKind::Alternation(ref subs) => {
            if subs.is_empty()
                || subs.len() > MAX_ALT_BRANCHES
                || *budget < subs.len()
            {
                return TrigramPlan::All;
            }
            let mut branches = Vec::with_capacity(subs.len());
            for (idx, sub) in subs.iter().enumerate() {
                let rem = subs.len() - idx;
                if *budget < rem {
                    return TrigramPlan::All;
                }
                let alloc = (*budget / rem).max(1);
                let mut sub_budget = alloc;
                let p = extract_trigram_plan(sub, &mut sub_budget);
                if !p.is_selective() {
                    return TrigramPlan::All;
                }
                *budget =
                    budget.saturating_sub(alloc.saturating_sub(sub_budget));
                branches.push(p);
            }
            TrigramPlan::or(branches)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RegexMatcherBuilder;
    use grep_matcher::Matcher;

    fn plan_satisfied_by(plan: &TrigramPlan, raw_hay: &[u8]) -> bool {
        let lowered: Vec<u8> =
            raw_hay.iter().map(u8::to_ascii_lowercase).collect();
        match plan {
            TrigramPlan::All => true,
            TrigramPlan::Tri(t) => lowered.windows(3).any(|w| w == t),
            TrigramPlan::And(subs) | TrigramPlan::FileAnd(subs) => {
                subs.iter().all(|s| plan_satisfied_by(s, raw_hay))
            }
            TrigramPlan::Or(subs) => {
                subs.iter().any(|s| plan_satisfied_by(s, raw_hay))
            }
        }
    }

    fn parse_ci_prefilter(pat: &str) -> Avx512CaseFoldPrefilter {
        let hir = regex_syntax::ParserBuilder::new()
            .case_insensitive(true)
            .build()
            .parse(pat)
            .unwrap();
        Avx512CaseFoldPrefilter::from_hir(&hir, true, false).unwrap()
    }

    fn assert_prefilter_sweep(
        pf: &Avx512CaseFoldPrefilter,
        needle: &[u8],
        hlens: impl IntoIterator<Item = usize>,
    ) {
        let nlen = needle.len();
        for hlen in hlens {
            let mut hay = vec![b'.'; hlen];
            assert_eq!(pf.find_candidate(&hay), None);
            if hlen >= nlen {
                let rem = hlen - nlen;
                for pos in [0, 1.min(rem), rem / 2, rem.saturating_sub(1), rem]
                {
                    hay.fill(b'.');
                    hay[pos..pos + nlen].copy_from_slice(needle);
                    let got = pf.find_candidate(&hay);
                    assert!(
                        matches!(got, Some(c) if c >= pos && c < pos + nlen)
                    );
                }
            }
        }
    }

    const PAT_14: &str = "alpha_quorum_01|bravo_kernel_02|charlie_fault_03|delta_panic_04|\
        echo_beacon_05|foxtrot_drift_06|golf_epoch_07|hotel_shard_08|\
        india_wal_09|juliet_raft_10|kilo_lease_11|lima_split_12|\
        mike_corrupt_13|november_zodiac_14";

    #[test]
    fn trigram_plan_and_unicode_casefold_soundness() {
        let m = RegexMatcherBuilder::new()
            .case_insensitive(true)
            .line_terminator(Some(b'\n'))
            .build("SCHED_KERNEL_ENTITY")
            .unwrap();
        let hay = "prefix line\nfoo \u{017f}CHED_\u{212a}ERNEL_entity bar\ntrailer\n";
        assert!(m.find_candidate_line(hay.as_bytes()).unwrap().is_some());
        assert!(m.is_match(hay.as_bytes()).unwrap());
        assert!(
            m.trigram_plan().is_selective()
                && plan_satisfied_by(m.trigram_plan(), hay.as_bytes())
        );
        assert!(!plan_satisfied_by(
            m.trigram_plan(),
            b"unrelated text without target"
        ));

        for (pat, exotic_hay) in [("sql", "\u{017f}QL"), ("key", "\u{212a}ey")]
        {
            let ms = RegexMatcherBuilder::new()
                .case_insensitive(true)
                .line_terminator(Some(b'\n'))
                .build(pat)
                .unwrap();
            assert!(ms.trigram_plan().is_selective());
            assert!(plan_satisfied_by(
                ms.trigram_plan(),
                exotic_hay.as_bytes()
            ));
            assert!(plan_satisfied_by(ms.trigram_plan(), pat.as_bytes()));
            assert!(!plan_satisfied_by(ms.trigram_plan(), b"zzz"));
        }

        let m_alt = RegexMatcherBuilder::new()
            .line_terminator(Some(b'\n'))
            .build("alpha_token|beta_secret")
            .unwrap();
        assert!(matches!(m_alt.trigram_plan(), TrigramPlan::Or(_)));
        let m_short = RegexMatcherBuilder::new()
            .line_terminator(Some(b'\n'))
            .build("alpha_token|xy")
            .unwrap();
        assert_eq!(m_short.trigram_plan(), &TrigramPlan::All);
        let m_opt = RegexMatcherBuilder::new()
            .line_terminator(Some(b'\n'))
            .build("(optional_prefix)?mandatory_core")
            .unwrap();
        assert!(m_opt.trigram_plan().is_selective());

        let branches: Vec<String> = (0..40)
            .map(|i| {
                format!(
                    "{}{i:02}_very_long_function_identifier_target_{i:02}",
                    (b'a' + (i % 26) as u8) as char
                )
            })
            .collect();
        let big_alt = branches.join("|");
        for ci in [false, true] {
            let m_big = RegexMatcherBuilder::new()
                .case_insensitive(ci)
                .line_terminator(Some(b'\n'))
                .build(&big_alt)
                .unwrap();
            let p_big = m_big.trigram_plan();
            assert!(p_big.is_selective());
            for b in &branches {
                assert!(plan_satisfied_by(p_big, b.as_bytes()));
                if ci {
                    assert!(plan_satisfied_by(
                        p_big,
                        b.to_ascii_uppercase().as_bytes()
                    ));
                }
            }
            assert!(!plan_satisfied_by(
                p_big,
                b"completely_unrelated_haystack_text"
            ));
        }

        let m_ext = RegexMatcherBuilder::new()
            .line_terminator(Some(b'\n'))
            .build(r"\.(py|js|ts|rs|go|sh|md|rb)")
            .unwrap();
        assert!(m_ext.trigram_plan().is_selective());
        for ext in [".py", ".js", ".ts", ".rs", ".go", ".sh", ".md", ".rb"] {
            assert!(plan_satisfied_by(m_ext.trigram_plan(), ext.as_bytes()));
        }
        assert!(!plan_satisfied_by(m_ext.trigram_plan(), b".cpp"));
    }

    /// `pat`'s prefilter on every tier this CPU has, including the scalar loop.
    fn prefilter_tiers(pat: &str) -> Vec<(SimdTier, Avx512CaseFoldPrefilter)> {
        #[allow(unused_mut)]
        let mut tiers = vec![SimdTier::Scalar];
        #[cfg(target_arch = "x86_64")]
        {
            tiers.push(SimdTier::Sse2);
            if std::is_x86_feature_detected!("ssse3") {
                tiers.push(SimdTier::Ssse3);
            }
            if std::is_x86_feature_detected!("avx2") {
                tiers.push(SimdTier::Avx2);
            }
            if std::is_x86_feature_detected!("avx512f")
                && std::is_x86_feature_detected!("avx512bw")
            {
                tiers.push(SimdTier::Avx512);
            }
        }
        #[cfg(target_arch = "aarch64")]
        tiers.push(SimdTier::Neon);
        tiers
            .into_iter()
            .map(|tier| {
                let mut pf = parse_ci_prefilter(pat);
                match pf {
                    Avx512CaseFoldPrefilter::Single(ref mut p) => {
                        p.simd_tier = tier
                    }
                    Avx512CaseFoldPrefilter::MultiAlt(ref mut p) => {
                        p.branches.iter_mut().for_each(|b| b.simd_tier = tier)
                    }
                }
                (tier, pf)
            })
            .collect()
    }

    /// Numbers of the lines that `is_match` accepts, visiting only those that
    /// `next` points into, the way the searcher does.
    fn matching_lines(
        hay: &[u8],
        mut next: impl FnMut(&[u8]) -> Option<usize>,
        is_match: impl Fn(&[u8]) -> bool,
    ) -> Vec<usize> {
        let (mut found, mut line, mut pos) = (vec![], 0, 0);
        while pos < hay.len() {
            let Some(hit) = next(&hay[pos..]).map(|at| pos + at) else {
                break;
            };
            while pos < hay.len() {
                let end = hay[pos..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(hay.len(), |i| pos + i + 1);
                let (start, this) = (pos, line);
                (pos, line) = (end, line + 1);
                if hit < end {
                    if is_match(hay[start..end].trim_ascii_end()) {
                        found.push(this);
                    }
                    break;
                }
            }
        }
        found
    }

    #[test]
    fn exotic_fold_atoms() {
        if detect_simd_tier() == SimdTier::Scalar {
            return;
        }
        let run = |pat: &str| match parse_ci_prefilter(pat) {
            Avx512CaseFoldPrefilter::Single(p) => {
                (String::from_utf8(p.targets.to_vec()).unwrap(), p.exotics)
            }
            _ => panic!("expected Single"),
        };
        let folds = |long_s, kelvin| ExoticFolds { long_s, kelvin };
        assert_eq!(run("status"), ("status".into(), folds(true, false)));
        assert_eq!(run("token"), ("token".into(), folds(false, true)));
        assert_eq!(run("s\u{212a}y"), ("sky".into(), folds(true, true)));
        assert_eq!(run("number"), ("number".into(), folds(false, false)));

        let atom = |pat: &str| {
            let hir = regex_syntax::parse(pat).unwrap();
            let HirKind::Class(ref cls) = *hir.kind() else {
                panic!("expected a class")
            };
            FoldAtom::from_class(cls)
        };
        assert!(atom("[sS]").is_some_and(|a| !a.exotic));
        assert!(atom("[sS\u{017f}]").is_some_and(|a| a.exotic));
        assert!(atom("[kK\u{212a}]").is_some_and(|a| a.exotic));
        for other in [
            "[sS\u{212a}]",
            "[kK\u{017f}]",
            "[tT\u{017f}]",
            "[s\u{017f}]",
            "[sS\u{017f}\u{212a}]",
            "[sSt\u{017f}]",
            "[sS\u{00e9}]",
        ] {
            assert_eq!(atom(other), None, "{other}");
        }
    }

    /// The non-ASCII folds are found at every offset of every window size.
    #[test]
    fn exotic_folds_at_every_offset() {
        if detect_simd_tier() == SimdTier::Scalar {
            return;
        }
        let words = [
            "ru\u{017f}t",
            "\u{017f}tatus",
            "statu\u{017f}",
            "to\u{212a}en",
            "\u{212a}ey",
            "s\u{017f}k\u{212a}",
            "\u{017f}\u{017f}\u{212a}\u{212a}",
            // The rarest letter comes first and the fold last.
            "zebra\u{017f}",
            "zigzagging_through_the_long_corridor\u{017f}",
        ];
        let mut pats = vec![
            "status",
            "token",
            "rust",
            "key",
            "sskk",
            "zebras",
            "zigzagging_through_the_long_corridors",
        ];
        if detect_simd_tier().has_teddy() {
            pats.push("status|token|rust|key|sskk");
        }
        for pat in pats {
            for (tier, pf) in prefilter_tiers(pat) {
                for word in words {
                    let folded =
                        word.replace('\u{017f}', "s").replace('\u{212a}', "k");
                    if !pat.split('|').any(|p| p == folded) {
                        continue;
                    }
                    let n = word.len();
                    for len in (n..=140).chain([191, 192, 193, 257]) {
                        for at in 0..=len - n {
                            let mut hay = vec![b'.'; len];
                            hay[at..at + n].copy_from_slice(word.as_bytes());
                            let got = pf.find_candidate(&hay);
                            assert!(
                                got.is_some_and(|c| (at..at + n).contains(&c)),
                                "{tier:?} {pat} {word} len={len} at={at}: {got:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// Following the candidates finds exactly the lines that match.
    #[test]
    fn exotic_folds_fuzz() {
        const ATOMS: [&str; 24] = [
            "s", "S", "\u{017f}", "k", "K", "\u{212a}", "\u{00e9}",
            "\u{201c}", "\u{2122}", "\u{0160}", "ru", "t", "to", "en", "ey",
            "tatu", "status", "TOKEN", "rust", "Key", " ", "........", "\n",
            "\n",
        ];
        if detect_simd_tier() == SimdTier::Scalar {
            return;
        }
        let rounds: usize = std::env::var("ZRG_FUZZ_ROUNDS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(400);
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut rng = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let mut pats =
            vec!["status", "token", "key", "sk", "ssk", "rust.*token"];
        if detect_simd_tier().has_teddy() {
            pats.push("status|token|rust|key");
            pats.push("tatu.*(?:rust|sky|tok)");
        }
        let mut hits = 0;
        for pat in pats {
            let tiers = prefilter_tiers(pat);
            let re = regex_automata::meta::Regex::new(&format!("(?i){pat}"))
                .unwrap();
            for _ in 0..rounds {
                let len = rng(400);
                let mut hay = Vec::new();
                while hay.len() < len {
                    hay.extend_from_slice(ATOMS[rng(ATOMS.len())].as_bytes());
                }
                let is_match = |line: &[u8]| re.is_match(line);
                let want = matching_lines(&hay, |_| Some(0), is_match);
                hits += want.len();
                for (tier, pf) in &tiers {
                    let got = matching_lines(
                        &hay,
                        |h| pf.find_candidate(h),
                        is_match,
                    );
                    assert_eq!(
                        got,
                        want,
                        "{tier:?} {pat} {:?}",
                        String::from_utf8_lossy(&hay)
                    );
                }
            }
        }
        assert!(hits > rounds);
    }

    /// Alternations of case sensitive literals: following the candidates finds
    /// exactly the lines that match, on every tier that has the kernel.
    #[test]
    fn exact_alternation_parity() {
        const FILLER: [&str; 12] = [
            " ",
            "\n",
            "\n",
            "e",
            "alph",
            "ravo",
            "ALPHA",
            "\u{e9}",
            "\u{20ac}",
            "golf_epoc",
            "................",
            "zz",
        ];
        let mut tiers = vec![];
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("ssse3") {
                tiers.push(SimdTier::Ssse3);
            }
            if std::is_x86_feature_detected!("avx2") {
                tiers.push(SimdTier::Avx2);
            }
            if std::is_x86_feature_detected!("avx512f")
                && std::is_x86_feature_detected!("avx512bw")
            {
                tiers.push(SimdTier::Avx512);
            }
        }
        #[cfg(target_arch = "aarch64")]
        tiers.push(SimdTier::Neon);
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut rng = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        for pat in [
            "alpha|bravo",
            "alpha|bravo|charlie|delta",
            "caf\u{e9}|na\u{ef}ve|\u{20ac}uro|alpha",
            "aab|aba|baa|abb",
            "one|two|three|four|five|six|seven|eight",
            PAT_14,
        ] {
            let hir = regex_syntax::parse(pat).unwrap();
            let re = regex_automata::meta::Regex::new(pat).unwrap();
            let is_match = |line: &[u8]| re.is_match(line);
            let words: Vec<&str> = pat.split('|').collect();
            for &tier in &tiers {
                let pf = MultiAltCaseFoldPrefilter::from_exact(&hir, tier);
                let Some(pf) = pf else {
                    assert!(
                        !tier.has_fast_exact_teddy(words.len()),
                        "{tier:?} {pat}"
                    );
                    continue;
                };
                for word in &words {
                    let n = word.len();
                    for len in (n..=140).chain([191, 192, 193, 257]) {
                        for at in 0..=len - n {
                            let mut hay = vec![b'.'; len];
                            assert_eq!(pf.find_candidate(&hay), None);
                            hay[at..at + n].copy_from_slice(word.as_bytes());
                            let got = pf.find_candidate(&hay);
                            assert!(
                                got.is_some_and(|c| (at..at + n).contains(&c)),
                                "{tier:?} {word} len={len} at={at}: {got:?}"
                            );
                        }
                    }
                }
                for _ in 0..400 {
                    let len = rng(900);
                    let mut hay = vec![];
                    while hay.len() < len {
                        let piece = match rng(5) {
                            0 => words[rng(words.len())],
                            _ => FILLER[rng(FILLER.len())],
                        };
                        hay.extend_from_slice(piece.as_bytes());
                    }
                    let want = matching_lines(&hay, |_| Some(0), is_match);
                    let got = matching_lines(
                        &hay,
                        |h| pf.find_candidate(h),
                        is_match,
                    );
                    assert_eq!(
                        got,
                        want,
                        "{tier:?} {pat} {:?}",
                        String::from_utf8_lossy(&hay)
                    );
                }
            }
        }
    }

    #[test]
    fn simd_casefold_and_teddy_multi_alt_parity() {
        let m_uni = RegexMatcherBuilder::new()
            .case_insensitive(true)
            .line_terminator(Some(b'\n'))
            .build("status_alpha_check|kernel_beta_probe|quorum_gamma_sync")
            .unwrap();
        for hay in [
            "header\nrow1 \u{017f}TATUS_ALPHA_CHECK ok\n",
            "header\nrow1 \u{212a}ERNEL_BETA_PROBE ok\n",
        ] {
            assert!(
                m_uni.find_candidate_line(hay.as_bytes()).unwrap().is_some()
            );
            assert!(m_uni.is_match(hay.as_bytes()).unwrap());
        }

        if detect_simd_tier() == SimdTier::Scalar {
            let hir = regex_syntax::ParserBuilder::new()
                .case_insensitive(true)
                .build()
                .parse("zengrep_scalar_fallback_check")
                .unwrap();
            assert!(
                Avx512CaseFoldPrefilter::from_hir(&hir, true, false).is_none()
            );
            return;
        }
        if !detect_simd_tier().has_teddy() {
            return;
        }

        let base = "zengrep_needle_casefold_alignment_verification_buffer_long_pattern_check_end";
        for nlen in [2usize, 3, 4, 8, 15, 16, 24, 31, 32, 48, 63, 64, 65, 76] {
            let needle = &base[..nlen];
            assert_prefilter_sweep(
                &parse_ci_prefilter(needle),
                needle.to_ascii_uppercase().as_bytes(),
                [0, 1, 15, 16, 31, 32, 63, 64, 65, 128, 195],
            );
        }

        let hir_ws = regex_syntax::ParserBuilder::new()
            .case_insensitive(true)
            .build()
            .parse(r"    \d{4}-\d{2}")
            .unwrap();
        assert!(
            Avx512CaseFoldPrefilter::from_hir(&hir_ws, true, true).is_none()
        );
        let Avx512CaseFoldPrefilter::Single(ref sf_te) =
            parse_ci_prefilter(r"        \d+te")
        else {
            panic!("expected Single");
        };
        assert_eq!(&*sf_te.targets, b"te");

        let pf = parse_ci_prefilter(PAT_14);
        assert!(matches!(pf, Avx512CaseFoldPrefilter::MultiAlt(_)));
        for target_up in ["CHARLIE_FAULT_03", "NOVEMBER_ZODIAC_14"] {
            assert_prefilter_sweep(
                &pf,
                target_up.as_bytes(),
                [0, 15, 16, 63, 64, 65, 66, 127, 128, 129, 210],
            );
        }
        let mut two_lines = vec![b'.'; 96];
        two_lines[4..22].copy_from_slice(b"NoVeMbEr_ZoDiAc_14");
        two_lines[24] = b'\n';
        two_lines[28..43].copy_from_slice(b"AlPhA_qUoRuM_01");
        assert!(pf.find_candidate(&two_lines).unwrap() < 24);

        let Avx512CaseFoldPrefilter::MultiAlt(ref m_ast) = parse_ci_prefilter(
            "(INFO|ERROR).*(quorum_split_alpha|mixedcase_fault_signal_|raft_lease_panic)",
        ) else {
            panic!("expected MultiAlt winner");
        };
        assert_eq!(m_ast.branches.len(), 3);

        #[cfg(target_arch = "x86_64")]
        if std::is_x86_feature_detected!("avx2") {
            let Avx512CaseFoldPrefilter::Single(mut sf) =
                parse_ci_prefilter("zengrep_avx2_anchor_check")
            else {
                panic!("expected Single");
            };
            sf.simd_tier = SimdTier::Avx2;
            assert_prefilter_sweep(
                &Avx512CaseFoldPrefilter::Single(sf),
                b"ZENGREP_AVX2_ANCHOR_CHECK",
                [0, 25, 31, 32, 33, 64, 140],
            );

            let Avx512CaseFoldPrefilter::MultiAlt(mut mf) =
                parse_ci_prefilter(PAT_14)
            else {
                panic!("expected MultiAlt");
            };
            mf.branches.iter_mut().for_each(|b| b.simd_tier = SimdTier::Avx2);
            let pf_multi = Avx512CaseFoldPrefilter::MultiAlt(mf);
            for target_up in
                ["ALPHA_QUORUM_01", "HOTEL_SHARD_08", "NOVEMBER_ZODIAC_14"]
            {
                assert_prefilter_sweep(
                    &pf_multi,
                    target_up.as_bytes(),
                    [0, 16, 33, 34, 63, 64, 65, 130, 175],
                );
            }
        }

        let pf_xwin = parse_ci_prefilter("aaaaajxzaaaaaaaaaaaajxz|jxz");
        for p in 10..80 {
            let mut hay = vec![b'.'; 200];
            hay[p..p + 23].copy_from_slice(b"AAAAAJXZAAAAAAAAAAAAJXZ");
            assert_eq!(
                pf_xwin.find_candidate(&hay),
                Some(p),
                "failed cross-window leftmost at p={p}"
            );
        }
        // Far from the start, only a short stretch before the hit is
        // rescanned. It must still reach a match from the previous window.
        for p in 1000..1130 {
            let mut hay = vec![b'.'; 1300];
            hay[p..p + 23].copy_from_slice(b"AAAAAJXZAAAAAAAAAAAAJXZ");
            assert_eq!(pf_xwin.find_candidate(&hay), Some(p), "p={p}");
            hay[p..p + 20].fill(b'.');
            assert_eq!(pf_xwin.find_candidate(&hay), Some(p + 20), "p={p}");
        }
    }
}
