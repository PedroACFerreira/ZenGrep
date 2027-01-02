use {
    grep_matcher::{
        ByteSet, Captures, LineMatchKind, LineTerminator, Match, Matcher,
        NoError,
    },
    regex_automata::{
        Anchored, Input, PatternID, meta::Regex,
        util::captures::Captures as AutomataCaptures,
    },
};

use crate::{
    config::Config,
    error::Error,
    literal::InnerLiterals,
    simd_accel::{Avx512CaseFoldPrefilter, TrigramPlan},
};

/// A builder for constructing a `Matcher` using regular expressions.
///
/// This builder re-exports many of the same options found on the regex crate's
/// builder, in addition to a few other options such as smart case, word
/// matching and the ability to set a line terminator which may enable certain
/// types of optimizations.
///
/// The syntax supported is documented as part of the regex crate:
/// <https://docs.rs/regex/#syntax>.
#[derive(Clone, Debug)]
pub struct RegexMatcherBuilder {
    config: Config,
    invalid_utf8_filter: Vec<String>,
    gnu_posix_longest: bool,
    #[cfg(unix)]
    gnu_posix: Option<(Vec<String>, bool, Vec<String>, bool)>,
}

#[inline]
fn is_gnu_grep_compat() -> bool {
    static COMPAT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *COMPAT.get_or_init(|| {
        std::env::var_os("ZRG_GNU_GREP_COMPAT").is_some_and(|v| v == "1")
    })
}

impl Default for RegexMatcherBuilder {
    fn default() -> RegexMatcherBuilder {
        RegexMatcherBuilder::new()
    }
}

impl RegexMatcherBuilder {
    /// Create a new builder for configuring a regex matcher.
    pub fn new() -> RegexMatcherBuilder {
        RegexMatcherBuilder {
            config: Config::default(),
            invalid_utf8_filter: vec![],
            gnu_posix_longest: false,
            #[cfg(unix)]
            gnu_posix: None,
        }
    }

    /// Build a new matcher using the current configuration for the provided
    /// pattern.
    ///
    /// The syntax supported is documented as part of the regex crate:
    /// <https://docs.rs/regex/#syntax>.
    pub fn build(&self, pattern: &str) -> Result<RegexMatcher, Error> {
        self.build_many(&[pattern])
    }

    /// Parse `pattern` into HIR and extract its [`TrigramPlan`] without
    /// compiling any NFA or DFA engines.
    pub fn build_trigram_plan(
        &self,
        pattern: &str,
    ) -> Result<TrigramPlan, Error> {
        #[cfg(unix)]
        if let Some((_, _, ref superset_pats, _)) = self.gnu_posix {
            let sup_chir = self.config.build_many(superset_pats)?;
            return Ok(TrigramPlan::from_hir(sup_chir.hir()));
        }
        let chir = self.config.build_many(&[pattern])?;
        Ok(TrigramPlan::from_hir(chir.hir()))
    }

    /// Build a new matcher using the current configuration for the provided
    /// patterns. The resulting matcher behaves as if all of the patterns
    /// given are joined together into a single alternation. That is, it
    /// reports matches where at least one of the given patterns matches.
    pub fn build_many<P: AsRef<str>>(
        &self,
        patterns: &[P],
    ) -> Result<RegexMatcher, Error> {
        let mut matcher = self.build_unfiltered(patterns)?;
        if !self.invalid_utf8_filter.is_empty() {
            let mut chir =
                self.config.build_many(&self.invalid_utf8_filter)?;
            if chir.config().whole_line {
                chir = chir.into_whole_line();
            }
            matcher.invalid_utf8_filter = Some(chir.to_regex()?);
        }
        Ok(matcher)
    }

    fn build_unfiltered<P: AsRef<str>>(
        &self,
        patterns: &[P],
    ) -> Result<RegexMatcher, Error> {
        let mut chir = self.config.build_many(patterns)?;
        #[cfg(unix)]
        let (gnu_posix, superset_meta) = if let Some((
            ref raw_pats,
            is_ere,
            ref superset_pats,
            ascii_needs_posix,
        )) = self.gnu_posix
        {
            let posix = crate::gnu_posix::GnuPosixRegex::new(
                raw_pats,
                is_ere,
                self.config.case_insensitive,
                self.config.word,
                self.config.whole_line,
            )?;
            let mut sup_chir = self.config.build_many(superset_pats)?;
            let sup_trigrams = TrigramPlan::from_hir(sup_chir.hir());
            if sup_chir.config().whole_line {
                sup_chir = sup_chir.into_whole_line();
            }
            let sup_non_matching = sup_chir.non_matching_bytes();
            let sup_re = sup_chir.to_regex()?;
            (
                Some(GnuPosixEngines {
                    posix,
                    non_ascii_superset: sup_re,
                    ascii_needs_posix,
                }),
                Some((sup_trigrams, sup_non_matching)),
            )
        } else {
            (None, None)
        };
        #[cfg(unix)]
        let has_gnu_posix = gnu_posix.is_some();
        #[cfg(not(unix))]
        let has_gnu_posix = false;

        #[cfg(unix)]
        let trigram_plan = superset_meta.as_ref().map_or_else(
            || TrigramPlan::from_hir(chir.hir()),
            |(t, _)| t.clone(),
        );
        #[cfg(not(unix))]
        let trigram_plan = TrigramPlan::from_hir(chir.hir());

        let gnu_word_utf8_compat = !has_gnu_posix
            && self.config.word
            && !self.config.whole_line
            && self.config.unicode
            && is_gnu_grep_compat();
        let gnu_word_regexes = if gnu_word_utf8_compat {
            Some((chir.to_regex()?, chir.to_regex_longest()?))
        } else {
            None
        };
        if chir.config().whole_line {
            chir = chir.into_whole_line();
        } else if chir.config().word {
            chir = chir.into_word();
        }
        let mut config = chir.config().clone();
        config.line_terminator = chir.line_terminator();

        if !has_gnu_posix
            && !gnu_word_utf8_compat
            && let regex_syntax::hir::HirKind::Literal(ref lit) =
                *chir.hir().kind()
            && !lit.0.is_empty()
            && lit.0.len() <= self.config.size_limit
            && self.config.ban.is_none_or(|b| !lit.0.contains(&b))
        {
            return Ok(RegexMatcher {
                config,
                plain_literal: Some(
                    memchr::memmem::Finder::new(&lit.0).into_owned(),
                ),
                regex: None,
                fast_line_regex: None,
                case_fold_prefilter: None,
                unicode_word_line_term: None,
                trigram_plan,
                non_matching_bytes: chir.non_matching_bytes(),
                gnu_word_regexes: None,
                invalid_utf8_filter: None,
                longest_regex: None,
                #[cfg(unix)]
                gnu_posix: None,
            });
        }

        #[cfg(unix)]
        let override_non_matching = superset_meta.map(|(_, nm)| nm);
        #[cfg(not(unix))]
        let override_non_matching: Option<ByteSet> = None;

        Self::finish_automata_matcher(
            config,
            chir,
            trigram_plan,
            override_non_matching,
            gnu_word_regexes,
            self.gnu_posix_longest,
            #[cfg(unix)]
            gnu_posix,
        )
    }

    #[inline(never)]
    fn finish_automata_matcher(
        config: Config,
        chir: crate::config::ConfiguredHIR,
        trigram_plan: TrigramPlan,
        override_non_matching: Option<ByteSet>,
        gnu_word_regexes: Option<(Regex, Regex)>,
        gnu_posix_longest: bool,
        #[cfg(unix)] gnu_posix: Option<GnuPosixEngines>,
    ) -> Result<RegexMatcher, Error> {
        let non_matching_bytes =
            override_non_matching.unwrap_or_else(|| chir.non_matching_bytes());
        let case_fold_prefilter = Avx512CaseFoldPrefilter::from_hir(
            chir.hir(),
            config.line_terminator.is_some(),
            config.case_insensitive,
        );
        // A folded pattern leaves the regex engine little to do but confirm
        // candidates; an exact one it may well be faster at.
        let regex =
            chir.to_regex_opts(case_fold_prefilter.as_ref().is_some_and(
                |pre| config.case_insensitive || !pre.is_exact(),
            ))?;
        let longest_regex = if gnu_posix_longest {
            Some(chir.to_regex_longest()?)
        } else {
            None
        };
        log::trace!("final regex: {:?}", chir.hir().to_string());
        let fast_line_regex = if case_fold_prefilter.is_some() {
            None
        } else {
            InnerLiterals::new(&chir, &regex).one_regex()?
        };

        let unicode_word_line_term = config
            .line_terminator
            .map(|lt| lt.as_byte())
            .filter(|&b| non_matching_bytes.contains(b))
            .filter(|_| {
                chir.hir().properties().look_set().contains_word_unicode()
            });

        Ok(RegexMatcher {
            config,
            plain_literal: None,
            regex: Some(regex),
            fast_line_regex,
            case_fold_prefilter,
            unicode_word_line_term,
            trigram_plan,
            non_matching_bytes,
            gnu_word_regexes,
            invalid_utf8_filter: None,
            longest_regex,
            #[cfg(unix)]
            gnu_posix,
        })
    }

    /// Build a new matcher from a plain alternation of literals.
    pub fn build_literals<B: AsRef<str>>(
        &self,
        literals: &[B],
    ) -> Result<RegexMatcher, Error> {
        self.build_many(literals)
    }

    /// Set patterns that a line holding invalid UTF-8 must match one of, in
    /// addition to one of the matcher's own patterns, to count as matching.
    ///
    /// This decides which lines match, through `Matcher::is_match` and
    /// `Matcher::find_candidate_line`, but not what matches within them. GNU
    /// grep has two matchers that disagree on invalid UTF-8 in the same way.
    pub fn invalid_utf8_filter<P: Into<String>>(
        &mut self,
        patterns: impl IntoIterator<Item = P>,
    ) -> &mut RegexMatcherBuilder {
        self.invalid_utf8_filter =
            patterns.into_iter().map(Into::into).collect();
        self
    }

    /// Enable POSIX leftmost-longest (`MatchKind::All`) match semantics.
    pub fn gnu_posix_longest(
        &mut self,
        yes: bool,
    ) -> &mut RegexMatcherBuilder {
        self.gnu_posix_longest = yes;
        self
    }

    /// Configure a Unix `libc::regcomp` companion engine for non-ASCII lines
    /// alongside a sound Rust regex superset for candidate line scanning and
    /// `.zidx` trigram extraction.
    #[cfg(unix)]
    pub fn gnu_posix_regex<P: Into<String>, S: Into<String>>(
        &mut self,
        raw_patterns: impl IntoIterator<Item = P>,
        is_ere: bool,
        non_ascii_superset: impl IntoIterator<Item = S>,
        ascii_needs_posix: bool,
    ) -> &mut RegexMatcherBuilder {
        self.gnu_posix = Some((
            raw_patterns.into_iter().map(Into::into).collect(),
            is_ere,
            non_ascii_superset.into_iter().map(Into::into).collect(),
            ascii_needs_posix,
        ));
        self
    }

    /// Set the value for the case insensitive (`i`) flag.
    pub fn case_insensitive(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.config.case_insensitive = yes;
        self
    }

    /// Whether to enable "smart case" or not.
    pub fn case_smart(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.config.case_smart = yes;
        self
    }

    /// Set the value for the multi-line matching (`m`) flag.
    pub fn multi_line(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.config.multi_line = yes;
        self
    }

    /// Set the value for the any character (`s`) flag.
    pub fn dot_matches_new_line(
        &mut self,
        yes: bool,
    ) -> &mut RegexMatcherBuilder {
        self.config.dot_matches_new_line = yes;
        self
    }

    /// Set the value for the greedy swap (`U`) flag.
    pub fn swap_greed(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.config.swap_greed = yes;
        self
    }

    /// Set the value for the ignore whitespace (`x`) flag.
    pub fn ignore_whitespace(
        &mut self,
        yes: bool,
    ) -> &mut RegexMatcherBuilder {
        self.config.ignore_whitespace = yes;
        self
    }

    /// Set the value for the Unicode (`u`) flag.
    pub fn unicode(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.config.unicode = yes;
        self
    }

    /// Whether to support octal syntax or not.
    pub fn octal(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.config.octal = yes;
        self
    }

    /// Set the approximate size limit of the compiled regular expression.
    pub fn size_limit(&mut self, bytes: usize) -> &mut RegexMatcherBuilder {
        self.config.size_limit = bytes;
        self
    }

    /// Set the approximate size of the cache used by the DFA.
    pub fn dfa_size_limit(
        &mut self,
        bytes: usize,
    ) -> &mut RegexMatcherBuilder {
        self.config.dfa_size_limit = bytes;
        self
    }

    /// Set the nesting limit for this parser.
    pub fn nest_limit(&mut self, limit: u32) -> &mut RegexMatcherBuilder {
        self.config.nest_limit = limit;
        self
    }

    /// Set an ASCII line terminator for the matcher.
    pub fn line_terminator(
        &mut self,
        line_term: Option<u8>,
    ) -> &mut RegexMatcherBuilder {
        self.config.line_terminator = line_term.map(LineTerminator::byte);
        self
    }

    /// Ban a byte from occurring in a regular expression pattern.
    pub fn ban_byte(&mut self, byte: Option<u8>) -> &mut RegexMatcherBuilder {
        self.config.ban = byte;
        self
    }

    /// Set the line terminator to `\r\n` and enable CRLF matching for `$` in
    /// regex patterns.
    pub fn crlf(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.config.line_terminator = yes.then(LineTerminator::crlf);
        self.config.crlf = yes;
        self
    }

    /// Require that all matches occur on word boundaries.
    pub fn word(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.config.word = yes;
        self
    }

    /// Whether the patterns should be treated as literal strings or not.
    pub fn fixed_strings(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.config.fixed_strings = yes;
        self
    }

    /// Whether each pattern should match the entire line or not.
    pub fn whole_line(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.config.whole_line = yes;
        self
    }
}

#[cfg(unix)]
#[derive(Clone, Debug)]
struct GnuPosixEngines {
    posix: crate::gnu_posix::GnuPosixRegex,
    non_ascii_superset: Regex,
    ascii_needs_posix: bool,
}

/// An implementation of the `Matcher` trait using Rust's standard regex
/// library.
#[derive(Clone, Debug)]
pub struct RegexMatcher {
    config: Config,
    plain_literal: Option<memchr::memmem::Finder<'static>>,
    regex: Option<Regex>,
    fast_line_regex: Option<Regex>,
    case_fold_prefilter: Option<Avx512CaseFoldPrefilter>,
    /// The line terminator, when the regex has a Unicode word boundary and cannot match across lines.
    unicode_word_line_term: Option<u8>,
    trigram_plan: TrigramPlan,
    non_matching_bytes: ByteSet,
    gnu_word_regexes: Option<(Regex, Regex)>,
    invalid_utf8_filter: Option<Regex>,
    longest_regex: Option<Regex>,
    #[cfg(unix)]
    gnu_posix: Option<GnuPosixEngines>,
}

#[inline]
fn is_gnu_word_char(ch: char) -> bool {
    if ch.is_ascii() {
        return ch.is_ascii_alphanumeric() || ch == '_';
    }
    if ch == '_' {
        return true;
    }
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn iswalnum(wc: u32) -> std::os::raw::c_int;
        }
        unsafe { iswalnum(ch as u32) != 0 }
    }
    #[cfg(not(unix))]
    {
        ch.is_alphanumeric()
    }
}

impl RegexMatcher {
    /// Returns the sound trigram query plan extracted from this regex's HIR.
    pub fn trigram_plan(&self) -> &TrigramPlan {
        &self.trigram_plan
    }

    /// Create a new matcher from the given pattern using the default
    /// configuration.
    pub fn new(pattern: &str) -> Result<RegexMatcher, Error> {
        RegexMatcherBuilder::new().build(pattern)
    }

    /// Create a new matcher from the given pattern using the default
    /// configuration, but matches lines terminated by `\n`.
    pub fn new_line_matcher(pattern: &str) -> Result<RegexMatcher, Error> {
        RegexMatcherBuilder::new().line_terminator(Some(b'\n')).build(pattern)
    }
}

/// Whether a word character starts at `at`. Invalid UTF-8 is never one.
#[inline]
pub(crate) fn gnu_word_char_at(haystack: &[u8], at: usize) -> bool {
    let tail = &haystack[at..haystack.len().min(at + 4)];
    match tail.first() {
        None => false,
        Some(b) if b.is_ascii() => is_gnu_word_char(char::from(*b)),
        Some(_) => tail
            .utf8_chunks()
            .next()
            .and_then(|chunk| chunk.valid().chars().next())
            .is_some_and(is_gnu_word_char),
    }
}

/// Whether a word character ends at `at`.
#[inline]
pub(crate) fn gnu_word_char_before(haystack: &[u8], at: usize) -> bool {
    let from = at.saturating_sub(4);
    let last = &haystack[from..at];
    last.iter().rposition(|&b| !is_utf8_continuation(b)).is_some_and(|i| {
        std::str::from_utf8(&last[i..])
            .is_ok_and(|s| s.chars().all(is_gnu_word_char))
    })
}

#[inline]
pub(crate) fn is_utf8_continuation(byte: u8) -> bool {
    byte & 0xC0 == 0x80
}

#[inline]
pub(crate) fn utf8_char_len_at(haystack: &[u8], at: usize) -> usize {
    let tail = &haystack[at..haystack.len().min(at.saturating_add(4))];
    match std::str::from_utf8(tail) {
        Ok(s) => s.chars().next().map_or(1, char::len_utf8),
        Err(e) if e.valid_up_to() > 0 => {
            std::str::from_utf8(&tail[..e.valid_up_to()])
                .ok()
                .and_then(|s| s.chars().next())
                .map_or(1, char::len_utf8)
        }
        Err(_) => 1,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IterStep {
    Emit,
    SkipDuplicateEmpty,
    Stop,
}

#[inline]
fn advance_empty_match(
    haystack: &[u8],
    m: Match,
    utf8_step: bool,
    last_end: &mut usize,
    last_match: &mut Option<usize>,
) -> IterStep {
    if m.is_empty() {
        let step =
            if utf8_step { utf8_char_len_at(haystack, m.end()) } else { 1 };
        let Some(next) = m.end().checked_add(step) else {
            return IterStep::Stop;
        };
        *last_end = next;
        if Some(m.end()) == *last_match {
            return IterStep::SkipDuplicateEmpty;
        }
    } else {
        *last_end = m.end();
    }
    *last_match = Some(m.end());
    IterStep::Emit
}

impl RegexMatcher {
    #[inline]
    fn verify_gnu_word_span(
        inner_re: &Regex,
        haystack: &[u8],
        abs_s: usize,
        abs_e: usize,
    ) -> bool {
        let inp =
            Input::new(haystack).span(abs_s..abs_e).anchored(Anchored::Yes);
        inner_re
            .find(inp)
            .is_some_and(|m| m.start() == abs_s && m.end() == abs_e)
    }

    /// Finds the next GNU `-w` match at or after `at`.
    ///
    /// `next_term_pos` caches where the line under search ends, for calls
    /// with the same `haystack` and increasing `at`.
    fn find_next_gnu_word(
        &self,
        haystack: &[u8],
        mut at: usize,
        next_term_pos: &mut Option<usize>,
    ) -> Option<Match> {
        let (ref inner_re, ref span_re) = *self.gnu_word_regexes.as_ref()?;
        let term_byte = self.config.line_terminator.map(|lt| lt.as_byte());
        while at <= haystack.len() {
            while haystack.get(at).is_some_and(|&b| is_utf8_continuation(b)) {
                at += 1;
            }
            let start = inner_re
                .find(Input::new(haystack).span(at..haystack.len()))?
                .start();
            at = start + 1;
            if gnu_word_char_before(haystack, start) {
                continue;
            }
            let line_end = match (term_byte, *next_term_pos) {
                (None, _) => haystack.len(),
                (Some(_), Some(end)) if start <= end => end,
                (Some(term), _) => {
                    let end = memchr::memchr(term, &haystack[start..])
                        .map_or(haystack.len(), |i| start + i);
                    *next_term_pos = Some(end);
                    end
                }
            };
            let Some(longest) = span_re.find(
                Input::new(haystack)
                    .span(start..line_end)
                    .anchored(Anchored::Yes),
            ) else {
                continue;
            };
            if !gnu_word_char_at(haystack, longest.end()) {
                return Some(Match::new(start, longest.end()));
            }
            for end in (start..longest.end()).rev() {
                if !is_utf8_continuation(haystack[end])
                    && !gnu_word_char_at(haystack, end)
                    && Self::verify_gnu_word_span(
                        span_re, haystack, start, end,
                    )
                {
                    return Some(Match::new(start, end));
                }
            }
        }
        None
    }

    #[inline(always)]
    fn find_plain_at(
        finder: &memchr::memmem::Finder<'_>,
        haystack: &[u8],
        at: usize,
    ) -> Option<Match> {
        let off = finder.find(haystack.get(at..)?)?;
        Some(Match::new(at + off, at + off + finder.needle().len()))
    }

    #[inline]
    fn populate_gnu_captures(
        &self,
        haystack: &[u8],
        m: Match,
        caps: &mut RegexCaptures,
    ) -> bool {
        let (Some((inner_re, _)), Some(gc)) =
            (self.gnu_word_regexes.as_ref(), caps.gnu_caps.as_mut())
        else {
            return false;
        };
        let inp = Input::new(haystack)
            .span(m.start()..m.end())
            .anchored(Anchored::Yes);
        inner_re.search_captures(&inp, gc);
        caps.use_gnu = true;
        gc.is_match()
    }

    #[inline(always)]
    fn use_gnu_posix(&self, haystack: &[u8]) -> bool {
        #[cfg(unix)]
        {
            self.gnu_posix
                .as_ref()
                .is_some_and(|gp| gp.ascii_needs_posix || !haystack.is_ascii())
        }
        #[cfg(not(unix))]
        {
            let _ = haystack;
            false
        }
    }

    #[inline]
    fn find_posix_longest_at(
        &self,
        haystack: &[u8],
        at: usize,
        next_term_pos: &mut Option<usize>,
    ) -> Option<Match> {
        let re = self.regex.as_ref()?;
        let m = re.find(Input::new(haystack).span(at..haystack.len()))?;
        let Some(ref longest_re) = self.longest_regex else {
            return Some(Match::new(m.start(), m.end()));
        };
        let start = m.start();
        let term_byte = self.config.line_terminator.map(|lt| lt.as_byte());
        let line_end = match (term_byte, *next_term_pos) {
            (None, _) => haystack.len(),
            (Some(_), Some(end)) if start <= end => end,
            (Some(term), _) => {
                let end = memchr::memchr(term, &haystack[start..])
                    .map_or(haystack.len(), |i| start + i);
                *next_term_pos = Some(end);
                end
            }
        };
        let longest = longest_re.find(
            Input::new(haystack).span(start..line_end).anchored(Anchored::Yes),
        )?;
        Some(Match::new(longest.start(), longest.end()))
    }

    #[cfg(unix)]
    fn find_with_gnu_posix(
        &self,
        haystack: &[u8],
        mut at: usize,
    ) -> Option<Match> {
        let gp = self.gnu_posix.as_ref()?;
        let term_byte = self.config.line_terminator.map(|lt| lt.as_byte());
        if haystack.is_empty() {
            return (at == 0).then(|| gp.posix.find_in_line(b"", 0)).flatten();
        }
        while at <= haystack.len() {
            if at == haystack.len()
                && term_byte.is_some_and(|t| haystack.last() == Some(&t))
            {
                break;
            }
            let line_start = term_byte
                .and_then(|t| memchr::memrchr(t, &haystack[..at]))
                .map_or(0, |i| i + 1);
            let line_end = term_byte
                .and_then(|t| memchr::memchr(t, &haystack[at..]))
                .map_or(haystack.len(), |i| at + i);
            let line = &haystack[line_start..line_end];
            let rel_at = at - line_start;
            if !gp.ascii_needs_posix && line.is_ascii() {
                if let Some(m) =
                    self.find_posix_longest_at(line, rel_at, &mut None)
                {
                    return Some(Match::new(
                        line_start + m.start(),
                        line_start + m.end(),
                    ));
                }
            } else if gp.non_ascii_superset.is_match(line)
                && let Some(m) = gp.posix.find_in_line(line, rel_at)
            {
                return Some(Match::new(
                    line_start + m.start(),
                    line_start + m.end(),
                ));
            }
            if line_end >= haystack.len() {
                break;
            }
            at = line_end + 1;
        }
        None
    }

    #[cfg(not(unix))]
    fn find_with_gnu_posix(
        &self,
        _haystack: &[u8],
        _at: usize,
    ) -> Option<Match> {
        None
    }

    #[inline]
    fn try_iter_at<E>(
        &self,
        haystack: &[u8],
        at: usize,
        mut caps: Option<&mut RegexCaptures>,
        mut on_match: impl FnMut(
            Match,
            Option<&mut RegexCaptures>,
        ) -> Result<bool, E>,
    ) -> Result<Result<(), E>, NoError> {
        if let Some(ref finder) = self.plain_literal {
            if let Some(ref mut c) = caps {
                c.plain_match = None;
            }
            if at > haystack.len() {
                return Ok(Ok(()));
            }
            let nlen = finder.needle().len();
            for off in finder.find_iter(&haystack[at..]) {
                let m = Match::new(at + off, at + off + nlen);
                if let Some(ref mut c) = caps {
                    c.plain_match = Some(m);
                }
                match on_match(m, caps.as_deref_mut()) {
                    Ok(true) => continue,
                    Ok(false) => return Ok(Ok(())),
                    Err(err) => return Ok(Err(err)),
                }
            }
            return Ok(Ok(()));
        }
        let use_posix = self.use_gnu_posix(haystack);
        let use_gnu = !use_posix
            && self.gnu_word_regexes.is_some()
            && !haystack.is_ascii();
        let utf8_step = use_posix
            || use_gnu
            || (is_gnu_grep_compat()
                && self.config.unicode
                && !haystack.is_ascii());
        let mut line_end = None;
        let (mut last_end, mut last_match) = (at, None);
        while last_end <= haystack.len() {
            let opt_m = if use_posix {
                let m = self.find_with_gnu_posix(haystack, last_end);
                if let Some(c) = caps.as_deref_mut() {
                    c.use_gnu = false;
                    c.use_plain = true;
                    c.plain_match = m;
                }
                m
            } else {
                match (use_gnu, caps.as_deref_mut()) {
                    (true, Some(c)) => match self.find_next_gnu_word(
                        haystack,
                        last_end,
                        &mut line_end,
                    ) {
                        Some(m)
                            if self.populate_gnu_captures(haystack, m, c) =>
                        {
                            c.use_plain = false;
                            Some(m)
                        }
                        _ => {
                            c.use_gnu = false;
                            c.use_plain = false;
                            None
                        }
                    },
                    (true, None) => self.find_next_gnu_word(
                        haystack,
                        last_end,
                        &mut line_end,
                    ),
                    (false, Some(c)) if self.longest_regex.is_some() => {
                        c.use_gnu = false;
                        c.use_plain = true;
                        let m = self.find_posix_longest_at(
                            haystack,
                            last_end,
                            &mut line_end,
                        );
                        c.plain_match = m;
                        m
                    }
                    (false, Some(c)) => {
                        c.use_gnu = false;
                        c.use_plain = false;
                        let input = Input::new(haystack)
                            .span(last_end..haystack.len());
                        self.regex
                            .as_ref()
                            .unwrap()
                            .search_captures(&input, c.captures_mut());
                        c.get(0)
                    }
                    (false, None) => self.find_posix_longest_at(
                        haystack,
                        last_end,
                        &mut line_end,
                    ),
                }
            };
            let Some(m) = opt_m else { break };
            match advance_empty_match(
                haystack,
                m,
                utf8_step,
                &mut last_end,
                &mut last_match,
            ) {
                IterStep::Emit => match on_match(m, caps.as_deref_mut()) {
                    Ok(true) => {}
                    Ok(false) => return Ok(Ok(())),
                    Err(err) => return Ok(Err(err)),
                },
                IterStep::SkipDuplicateEmpty => continue,
                IterStep::Stop => break,
            }
        }
        Ok(Ok(()))
    }
}

impl RegexMatcher {
    /// `shortest_match` for a regex with a Unicode word boundary, in windows of whole lines.
    ///
    /// A DFA gives up on such a regex at the first non-ASCII byte, and a much slower engine then
    /// rescans everything it was handed. No match contains `term`, so windows that stop at one find the
    /// same match while only those holding non-ASCII text pay for it. Callers resume after every
    /// matching line, so nothing past the window under search may be inspected: windows start small and
    /// double only across match-free ASCII text.
    fn shortest_match_by_lines(
        &self,
        haystack: &[u8],
        term: u8,
    ) -> Option<usize> {
        let re = self.regex.as_ref().unwrap();
        const MIN_WINDOW: usize = 1024;
        const MAX_WINDOW: usize = 64 * 1024;
        let (mut start, mut size) = (0, MIN_WINDOW);
        loop {
            let rest = &haystack[start..];
            if size > MIN_WINDOW && !rest[..size.min(rest.len())].is_ascii() {
                size = MIN_WINDOW;
            }
            let line_end = rest.get(..size).and_then(|window| {
                memchr::memrchr(term, window).or_else(|| {
                    memchr::memchr(term, &rest[size..]).map(|i| size + i)
                })
            });
            let end = line_end.map_or(haystack.len(), |i| start + i);
            if let Some(hm) =
                re.search_half(&Input::new(haystack).span(start..end))
            {
                return Some(hm.offset());
            }
            start += line_end? + 1;
            size = (size * 2).min(MAX_WINDOW);
        }
    }
}

impl Matcher for RegexMatcher {
    type Captures = RegexCaptures;
    type Error = NoError;

    #[inline]
    fn find_at(
        &self,
        haystack: &[u8],
        at: usize,
    ) -> Result<Option<Match>, NoError> {
        if let Some(ref finder) = self.plain_literal {
            return Ok(Self::find_plain_at(finder, haystack, at));
        }
        if self.use_gnu_posix(haystack) {
            return Ok(self.find_with_gnu_posix(haystack, at));
        }
        if self.gnu_word_regexes.is_some() && !haystack.is_ascii() {
            return Ok(self.find_next_gnu_word(haystack, at, &mut None));
        }
        Ok(self.find_posix_longest_at(haystack, at, &mut None))
    }

    #[inline]
    fn new_captures(&self) -> Result<RegexCaptures, NoError> {
        if self.plain_literal.is_some() {
            return Ok(RegexCaptures::new_plain());
        }
        let re = self.regex.as_ref().unwrap();
        Ok(RegexCaptures::new(
            re.create_captures(),
            self.gnu_word_regexes.as_ref().map(|(r, _)| r.create_captures()),
        ))
    }

    #[inline]
    fn capture_count(&self) -> usize {
        if self.plain_literal.is_some() {
            return 1;
        }
        self.regex.as_ref().unwrap().captures_len()
    }

    #[inline]
    fn capture_index(&self, name: &str) -> Option<usize> {
        if self.plain_literal.is_some() {
            return None;
        }
        self.regex
            .as_ref()
            .unwrap()
            .group_info()
            .to_index(PatternID::ZERO, name)
    }

    #[inline]
    fn try_find_iter<F, E>(
        &self,
        haystack: &[u8],
        matched: F,
    ) -> Result<Result<(), E>, NoError>
    where
        F: FnMut(Match) -> Result<bool, E>,
    {
        self.try_find_iter_at(haystack, 0, matched)
    }

    #[inline]
    fn try_find_iter_at<F, E>(
        &self,
        haystack: &[u8],
        at: usize,
        mut matched: F,
    ) -> Result<Result<(), E>, NoError>
    where
        F: FnMut(Match) -> Result<bool, E>,
    {
        self.try_iter_at(haystack, at, None, |m, _| matched(m))
    }

    #[inline]
    fn try_captures_iter_at<F, E>(
        &self,
        haystack: &[u8],
        at: usize,
        caps: &mut RegexCaptures,
        mut matched: F,
    ) -> Result<Result<(), E>, NoError>
    where
        F: FnMut(&RegexCaptures) -> Result<bool, E>,
    {
        self.try_iter_at(haystack, at, Some(caps), |_, c| matched(c.unwrap()))
    }

    #[inline]
    fn captures_at(
        &self,
        haystack: &[u8],
        at: usize,
        caps: &mut RegexCaptures,
    ) -> Result<bool, NoError> {
        if let Some(ref finder) = self.plain_literal {
            caps.plain_match = Self::find_plain_at(finder, haystack, at);
            return Ok(caps.plain_match.is_some());
        }
        if self.use_gnu_posix(haystack) {
            caps.use_gnu = false;
            caps.use_plain = true;
            caps.plain_match = self.find_with_gnu_posix(haystack, at);
            return Ok(caps.plain_match.is_some());
        }
        if self.gnu_word_regexes.is_some() && !haystack.is_ascii() {
            let Some(m) = self.find_next_gnu_word(haystack, at, &mut None)
            else {
                caps.use_gnu = false;
                caps.use_plain = false;
                return Ok(false);
            };
            if caps.gnu_caps.is_some() {
                caps.use_plain = false;
                return Ok(self.populate_gnu_captures(haystack, m, caps));
            }
        }
        caps.use_gnu = false;
        if self.longest_regex.is_some() {
            caps.use_plain = true;
            caps.plain_match =
                self.find_posix_longest_at(haystack, at, &mut None);
            return Ok(caps.plain_match.is_some());
        }
        let input = Input::new(haystack).span(at..haystack.len());
        caps.use_plain = false;
        let caps = caps.captures_mut();
        self.regex.as_ref().unwrap().search_captures(&input, caps);
        Ok(caps.is_match())
    }

    #[inline]
    fn shortest_match_at(
        &self,
        haystack: &[u8],
        at: usize,
    ) -> Result<Option<usize>, NoError> {
        if let Some(ref finder) = self.plain_literal {
            return Ok(
                Self::find_plain_at(finder, haystack, at).map(|m| m.end())
            );
        }
        if self.use_gnu_posix(haystack) {
            return Ok(self
                .find_with_gnu_posix(haystack, at)
                .map(|m| m.end()));
        }
        if self.gnu_word_regexes.is_some() && !haystack.is_ascii() {
            return Ok(self
                .find_next_gnu_word(haystack, at, &mut None)
                .map(|m| m.end()));
        }
        let input = Input::new(haystack).span(at..haystack.len());
        Ok(self
            .regex
            .as_ref()
            .unwrap()
            .search_half(&input)
            .map(|hm| hm.offset()))
    }

    #[inline]
    fn non_matching_bytes(&self) -> Option<&ByteSet> {
        Some(&self.non_matching_bytes)
    }

    #[inline]
    fn line_terminator(&self) -> Option<LineTerminator> {
        self.config.line_terminator
    }

    #[inline]
    fn is_match(&self, haystack: &[u8]) -> Result<bool, NoError> {
        Ok(self.shortest_match_at(haystack, 0)?.is_some()
            && self.invalid_utf8_filter.as_ref().is_none_or(|filter| {
                std::str::from_utf8(haystack).is_ok()
                    || filter.is_match(haystack)
            }))
    }

    #[inline]
    fn find_candidate_line(
        &self,
        haystack: &[u8],
    ) -> Result<Option<LineMatchKind>, NoError> {
        Ok(match self.find_unfiltered_line(haystack)? {
            Some(LineMatchKind::Confirmed(at))
                if self.invalid_utf8_filter.is_some() =>
            {
                Some(LineMatchKind::Candidate(at))
            }
            kind => kind,
        })
    }
}

impl RegexMatcher {
    #[inline]
    fn find_unfiltered_line(
        &self,
        haystack: &[u8],
    ) -> Result<Option<LineMatchKind>, NoError> {
        if let Some(ref finder) = self.plain_literal {
            let nlen = finder.needle().len();
            return Ok(finder
                .find(haystack)
                .map(|off| LineMatchKind::Confirmed(off + nlen)));
        }
        #[cfg(unix)]
        if let Some(ref gp) = self.gnu_posix
            && (gp.ascii_needs_posix || !haystack.is_ascii())
        {
            return Ok(gp
                .non_ascii_superset
                .search_half(&Input::new(haystack))
                .map(|hm| LineMatchKind::Candidate(hm.offset())));
        }
        if let Some(ref pre) = self.case_fold_prefilter {
            let hit = pre.find_candidate(haystack);
            return Ok(if pre.is_whole_regex() {
                hit.map(LineMatchKind::Confirmed)
            } else {
                hit.map(LineMatchKind::Candidate)
            });
        }
        Ok(match self.fast_line_regex {
            Some(ref regex) => regex
                .search_half(&Input::new(haystack))
                .map(|hm| LineMatchKind::Candidate(hm.offset())),
            None => {
                match (self.unicode_word_line_term, &self.gnu_word_regexes) {
                    (Some(term), None) => {
                        self.shortest_match_by_lines(haystack, term)
                    }
                    _ => self.shortest_match(haystack)?,
                }
                .map(LineMatchKind::Confirmed)
            }
        })
    }
}

/// Represents the match offsets of each capturing group in a match.
#[derive(Clone, Debug)]
pub struct RegexCaptures {
    caps: Option<AutomataCaptures>,
    plain_match: Option<Match>,
    gnu_caps: Option<AutomataCaptures>,
    use_gnu: bool,
    use_plain: bool,
}

impl Captures for RegexCaptures {
    #[inline]
    fn len(&self) -> usize {
        match self.caps {
            Some(ref c) => c.group_info().all_group_len(),
            None => 1,
        }
    }

    #[inline]
    fn get(&self, i: usize) -> Option<Match> {
        if self.use_plain {
            return if i == 0 { self.plain_match } else { None };
        }
        let Some(ref base_caps) = self.caps else {
            return if i == 0 { self.plain_match } else { None };
        };
        let active = if self.use_gnu {
            self.gnu_caps.as_ref().unwrap_or(base_caps)
        } else {
            base_caps
        };
        active.get_group(i).map(|sp| Match::new(sp.start, sp.end))
    }
}

impl RegexCaptures {
    #[inline]
    pub(crate) fn new_plain() -> RegexCaptures {
        RegexCaptures {
            caps: None,
            plain_match: None,
            gnu_caps: None,
            use_gnu: false,
            use_plain: false,
        }
    }

    #[inline]
    pub(crate) fn new(
        caps: AutomataCaptures,
        gnu_caps: Option<AutomataCaptures>,
    ) -> RegexCaptures {
        RegexCaptures {
            caps: Some(caps),
            plain_match: None,
            gnu_caps,
            use_gnu: false,
            use_plain: false,
        }
    }

    #[inline]
    pub(crate) fn captures_mut(&mut self) -> &mut AutomataCaptures {
        self.caps.as_mut().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word() {
        let matcher =
            RegexMatcherBuilder::new().word(true).build(r"-2").unwrap();
        assert!(matcher.is_match(b"abc -2 foo").unwrap());

        let matcher =
            RegexMatcherBuilder::new().word(false).build(r"\b-2\b").unwrap();
        assert!(!matcher.is_match(b"abc -2 foo").unwrap());
    }

    #[test]
    fn line_terminator() {
        let matcher = RegexMatcherBuilder::new().build(r"abc\sxyz").unwrap();
        assert!(matcher.is_match(b"abc\nxyz").unwrap());

        let matcher = RegexMatcherBuilder::new()
            .line_terminator(Some(b'\n'))
            .build(r"abc\sxyz")
            .unwrap();
        assert!(!matcher.is_match(b"abc\nxyz").unwrap());
    }

    /// The filter only has a say on lines with invalid UTF-8, and only on
    /// whether they match.
    #[test]
    fn invalid_utf8_filter() {
        let matcher = RegexMatcherBuilder::new()
            .line_terminator(Some(b'\n'))
            .invalid_utf8_filter(["ab", "cd"])
            .build(r"a(?-u:\xFF)?")
            .unwrap();
        for (line, want) in [
            (&b"a"[..], true),
            (b"x", false),
            (b"a\xFF", false),
            (b"a\xFFab", true),
            (b"\xFFcd", false),
            (b"\xFFcda", true),
        ] {
            assert_eq!(matcher.is_match(line).unwrap(), want, "{line:?}");
        }
        assert_eq!(matcher.find(b"a\xFF").unwrap(), Some(Match::new(0, 2)));
        assert!(matches!(
            matcher.find_candidate_line(b"x\na\xFF\n").unwrap(),
            Some(LineMatchKind::Candidate(_))
        ));
    }

    #[test]
    fn line_terminator_error() {
        assert!(
            RegexMatcherBuilder::new()
                .line_terminator(Some(b'\n'))
                .build(r"a\nz")
                .is_err()
        );
    }

    #[test]
    fn line_terminator_crlf() {
        let matcher = RegexMatcherBuilder::new()
            .multi_line(true)
            .build(r"abc$")
            .unwrap();
        assert!(matcher.is_match(b"abc\n").unwrap());
        assert!(!matcher.is_match(b"abc\r\n").unwrap());

        let matcher = RegexMatcherBuilder::new()
            .multi_line(true)
            .crlf(true)
            .build(r"abc$")
            .unwrap();
        assert!(matcher.is_match(b"abc\r\n").unwrap());
    }

    #[test]
    fn line_terminator_nul() {
        let matcher = RegexMatcherBuilder::new()
            .multi_line(true)
            .line_terminator(Some(b'\x00'))
            .build(r"^abc$")
            .unwrap();
        assert!(matcher.is_match(b"abc\x00").unwrap());
        assert!(matcher.is_match(b"\x00abc\x00").unwrap());
        assert!(!matcher.is_match(b"abc\n").unwrap());

        let matcher = RegexMatcherBuilder::new()
            .line_terminator(Some(b'\x00'))
            .whole_line(true)
            .build(r"bar")
            .unwrap();
        assert!(matcher.is_match(b"foo\x00bar\x00quux\x00").unwrap());
        assert!(!matcher.is_match(b"foobar\x00").unwrap());
    }

    #[test]
    fn case_smart() {
        let matcher =
            RegexMatcherBuilder::new().case_smart(true).build(r"abc").unwrap();
        assert!(matcher.is_match(b"ABC").unwrap());

        let matcher =
            RegexMatcherBuilder::new().case_smart(true).build(r"aBc").unwrap();
        assert!(matcher.plain_literal.is_some());
        assert!(matcher.is_match(b"aBc").unwrap());
        assert!(!matcher.is_match(b"ABC").unwrap());

        // `ignore_whitespace(true)` must strip spaces even when no meta characters appear,
        // while `fixed_strings(true)` must keep spaces literal even with `case_insensitive(true)`.
        let ws_re = RegexMatcherBuilder::new()
            .ignore_whitespace(true)
            .build("foo bar")
            .unwrap();
        assert!(ws_re.is_match(b"foobar").unwrap());
        assert!(!ws_re.is_match(b"foo bar").unwrap());

        let ws_fixed = RegexMatcherBuilder::new()
            .fixed_strings(true)
            .case_insensitive(true)
            .ignore_whitespace(true)
            .build("foo bar")
            .unwrap();
        assert!(ws_fixed.is_match(b"FOO BAR").unwrap());
        assert!(!ws_fixed.is_match(b"FOOBAR").unwrap());

        // `ban_byte` must reject banned bytes across multi-literal alternations too.
        let banned = RegexMatcherBuilder::new()
            .ban_byte(Some(b'\x00'))
            .build_many(&["clean", "bad\x00lit"]);
        assert!(matches!(
            banned.unwrap_err().kind(),
            crate::ErrorKind::Banned(0)
        ));

        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        for pat in
            [r"(fatal|panic|oom|timeout)\s+[0-9]+", r"error.*connection"]
        {
            let m_suf = RegexMatcherBuilder::new()
                .case_insensitive(true)
                .line_terminator(Some(b'\n'))
                .build(pat)
                .unwrap();
            if crate::simd_accel::detect_simd_tier().has_teddy() {
                assert!(
                    m_suf.case_fold_prefilter.is_some()
                        && m_suf.fast_line_regex.is_none(),
                    "pat={pat}"
                );
            }
            for line in [
                &b"ok line\n"[..],
                b"FATAL   503 reset\n",
                b"Panic 42\n",
                b"fatal no_digits\n",
                b"ERROR: lost Connection\n",
            ] {
                if m_suf.is_match(line).unwrap() {
                    assert!(
                        m_suf.find_candidate_line(line).unwrap().is_some(),
                        "missed candidate on {line:?}"
                    );
                }
            }
        }
    }

    #[test]
    #[ignore]
    fn candidate_lines() {
        let matcher = RegexMatcherBuilder::new().build(r"\wfoo\s").unwrap();
        let m = matcher.find_candidate_line(b"afoo ").unwrap().unwrap();
        assert!(matches!(m, LineMatchKind::Confirmed(_)));

        let matcher = RegexMatcherBuilder::new()
            .line_terminator(Some(b'\n'))
            .build(r"\wfoo\s")
            .unwrap();
        let m = matcher.find_candidate_line(b"afoo ").unwrap().unwrap();
        assert!(matches!(m, LineMatchKind::Candidate(_)));
    }

    /// `(?i)` words with an `s` or `k` still find the lines that spell it with
    /// U+017F or U+212A, wherever those fall in the prefilter's vectors.
    #[test]
    fn case_insensitive_long_s_and_kelvin_lines() {
        let words = [
            "ru\u{017f}t",
            "\u{017f}tatus",
            "to\u{212a}en",
            "\u{212a}ey",
            "s\u{017f}k\u{212a}",
            "RUST",
        ];
        for pat in [
            "(?i)status|token|rust|key",
            "(?i)status",
            "(?i)token",
            "(?i)rust",
            "(?i)key",
            "(?i)sskk",
        ] {
            for (pat, bounded) in
                [(pat.to_string(), false), (format!(r"\b(?:{pat})\b"), true)]
            {
                let m = RegexMatcherBuilder::new()
                    .line_terminator(Some(b'\n'))
                    .build(&pat)
                    .unwrap();
                if crate::simd_accel::detect_simd_tier().has_teddy() {
                    assert!(m.case_fold_prefilter.is_some(), "{pat}");
                }
                for word in words {
                    let folded = word.to_lowercase().replace('\u{017f}', "s");
                    let matches = pat
                        .trim_start_matches(r"\b(?:")
                        .trim_start_matches("(?i)")
                        .trim_end_matches(r")\b")
                        .split('|')
                        .any(|p| p == folded);
                    for pad in (0..=70).chain(120..=132) {
                        for (sep, tail) in
                            [(" ", ""), (" ", " x\n"), ("x", "x\nnone\n")]
                        {
                            let mut hay = vec![b'.'; pad];
                            if pad > 8 {
                                hay[pad / 2] = b'\n';
                            }
                            hay.extend_from_slice(sep.as_bytes());
                            let at = hay.len();
                            hay.extend_from_slice(word.as_bytes());
                            hay.extend_from_slice(tail.as_bytes());

                            let want = matches && !(bounded && sep == "x");
                            assert_eq!(m.is_match(&hay).unwrap(), want);
                            let got = m.find_candidate_line(&hay).unwrap();
                            if want {
                                let line =
                                    if pad > 8 { pad / 2 + 1 } else { 0 };
                                let Some(
                                    LineMatchKind::Candidate(off)
                                    | LineMatchKind::Confirmed(off),
                                ) = got
                                else {
                                    panic!("{pat} missed {word} at {at}");
                                };
                                assert!(
                                    (line..=at + word.len()).contains(&off),
                                    "{pat} {word} at {at}: {off}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// Windowed search for Unicode word boundaries reports exactly what one whole-buffer search does.
    #[test]
    fn unicode_word_windows_match_whole_buffer() {
        const ATOMS: [&str; 16] = [
            "ab", "AB12", "x", "_", " ", " ", "-", "7", "é", "ß9", "“",
            "\u{4e00}", "\r", "\0", "§ AB12", "foo_bar",
        ];
        let rounds: usize = std::env::var("ZRG_FUZZ_ROUNDS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60);
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut rng = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let mut hits = 0;
        for (pat, word) in [
            (r"\b[A-Z]{2}\d{2}\b", false),
            (r"\b\d+$", false),
            (r"^\w+\b", false),
            (r"\b", false),
            (r"\B", false),
            (r"x*\b", false),
            (r"\bé|\d\b\s", false),
            (r"[a-z]+\d", true),
            (r"\w{9,}", true),
            (r"\W+", true),
        ] {
            for term in [Some(b'\n'), Some(0), None] {
                let mut b = RegexMatcherBuilder::new();
                b.multi_line(true).word(word).line_terminator(term);
                if term.is_none() {
                    b.crlf(true);
                }
                let m = b.build(pat).unwrap();
                let term = term.unwrap_or(b'\n');
                for _ in 0..rounds {
                    let mut hay = Vec::new();
                    let (len, line, ascii) =
                        (rng(5_000), 1 + rng(400), rng(3) == 0);
                    while hay.len() < len {
                        let atom = ATOMS[rng(ATOMS.len())];
                        if !ascii || atom.is_ascii() {
                            hay.extend_from_slice(atom.as_bytes());
                        }
                        if rng(line) == 0 {
                            hay.push(term);
                        }
                        if !ascii && rng(200) == 0 {
                            hay.push(0xff);
                        }
                    }
                    let mut at = 0;
                    while at < hay.len() {
                        let want = m.shortest_match(&hay[at..]).unwrap();
                        assert_eq!(
                            m.shortest_match_by_lines(&hay[at..], term),
                            want,
                            "{pat:?} {:?}",
                            &hay[at..]
                        );
                        let Some(end) = want else { break };
                        hits += 1;
                        at = memchr::memchr(term, &hay[at + end..])
                            .map_or(hay.len(), |i| at + end + i + 1);
                    }
                }
            }
        }
        assert!(hits > 1_000, "{hits}");
    }
}
