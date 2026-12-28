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
        RegexMatcherBuilder { config: Config::default() }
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
        let mut chir = self.config.build_many(patterns)?;
        let trigram_plan = TrigramPlan::from_hir(chir.hir());
        let gnu_word_utf8_compat = self.config.word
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

        if !gnu_word_utf8_compat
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
            });
        }

        Self::finish_automata_matcher(
            config,
            chir,
            trigram_plan,
            gnu_word_regexes,
        )
    }

    #[inline(never)]
    fn finish_automata_matcher(
        config: Config,
        chir: crate::config::ConfiguredHIR,
        trigram_plan: TrigramPlan,
        gnu_word_regexes: Option<(Regex, Regex)>,
    ) -> Result<RegexMatcher, Error> {
        let non_matching_bytes = chir.non_matching_bytes();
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
        })
    }

    /// Build a new matcher from a plain alternation of literals.
    pub fn build_literals<B: AsRef<str>>(
        &self,
        literals: &[B],
    ) -> Result<RegexMatcher, Error> {
        self.build_many(literals)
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

struct GnuWordSegCursor<'h> {
    haystack: &'h [u8],
    pos: usize,
    sub: &'h str,
    step_past: usize,
    next_term_pos: Option<usize>,
    done: bool,
}

impl<'h> GnuWordSegCursor<'h> {
    #[inline]
    fn new(haystack: &'h [u8]) -> Self {
        let mut c = Self {
            haystack,
            pos: 0,
            sub: "",
            step_past: 0,
            next_term_pos: None,
            done: haystack.is_empty(),
        };
        if !c.done {
            c.set_pos(0);
        }
        c
    }

    #[inline]
    fn set_pos(&mut self, pos: usize) {
        self.pos = pos;
        self.next_term_pos = None;
        match std::str::from_utf8(&self.haystack[pos..]) {
            Ok(s) => {
                self.sub = s;
                self.step_past = self.haystack.len();
            }
            Err(err) => {
                let vlen = err.valid_up_to();
                let ilen = err
                    .error_len()
                    .unwrap_or(self.haystack.len() - pos - vlen)
                    .max(1);
                self.sub =
                    std::str::from_utf8(&self.haystack[pos..pos + vlen])
                        .unwrap_or("");
                self.step_past = pos + vlen + ilen;
            }
        }
    }

    #[inline]
    fn advance_segment(&mut self) {
        if self.step_past <= self.pos || self.step_past >= self.haystack.len()
        {
            self.done = true;
        } else {
            self.set_pos(self.step_past);
        }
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
        let step = if utf8_step {
            let tail = &haystack
                [m.end()..haystack.len().min(m.end().saturating_add(4))];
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
        } else {
            1
        };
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

    fn find_in_gnu_word_utf8_segment(
        &self,
        haystack: &[u8],
        sub: &str,
        pos: usize,
        start_local_at: usize,
        next_term_pos: &mut Option<usize>,
    ) -> Option<Match> {
        let (ref inner_re, ref span_re) = *self.gnu_word_regexes.as_ref()?;
        let term_byte = self.config.line_terminator.map(|lt| lt.as_byte());
        let mut local_at = start_local_at;
        while local_at <= sub.len() {
            while local_at < sub.len() && !sub.is_char_boundary(local_at) {
                local_at += 1;
            }
            let inp = Input::new(sub).span(local_at..sub.len());
            let Some(m) = inner_re.find(inp) else {
                break;
            };
            let ms = m.start();
            let left_ok =
                !sub[..ms].chars().next_back().is_some_and(is_gnu_word_char);
            if left_ok {
                let rec_end = match term_byte {
                    Some(tb) => match *next_term_pos {
                        Some(tp) if ms <= tp => tp,
                        _ => {
                            let tp = memchr::memchr(tb, &sub.as_bytes()[ms..])
                                .map_or(sub.len(), |i| ms + i);
                            *next_term_pos = Some(tp);
                            tp
                        }
                    },
                    None => sub.len(),
                };
                if let Some(max_m) = span_re.find(
                    Input::new(haystack)
                        .span((pos + ms)..(pos + rec_end))
                        .anchored(Anchored::Yes),
                ) {
                    let max_me = max_m.end() - pos;
                    if !sub[max_me..]
                        .chars()
                        .next()
                        .is_some_and(is_gnu_word_char)
                    {
                        return Some(Match::new(pos + ms, pos + max_me));
                    }
                    for cand_end in (ms..max_me).rev() {
                        if !sub.is_char_boundary(cand_end)
                            || sub[cand_end..]
                                .chars()
                                .next()
                                .is_some_and(is_gnu_word_char)
                        {
                            continue;
                        }
                        if Self::verify_gnu_word_span(
                            span_re,
                            haystack,
                            pos + ms,
                            pos + cand_end,
                        ) {
                            return Some(Match::new(pos + ms, pos + cand_end));
                        }
                    }
                }
            }
            let step = sub[ms..].chars().next().map_or(1, char::len_utf8);
            let Some(next) = ms.checked_add(step) else {
                break;
            };
            local_at = next;
        }
        None
    }

    /// Finds the next GNU `-w` match at or after `at`, scanning the valid UTF-8
    /// segments of `cursor`'s haystack in order.
    #[inline]
    fn find_next_gnu_word(
        &self,
        cursor: &mut GnuWordSegCursor<'_>,
        at: usize,
    ) -> Option<Match> {
        while !cursor.done {
            if cursor.pos + cursor.sub.len() >= at
                && let Some(m) = self.find_in_gnu_word_utf8_segment(
                    cursor.haystack,
                    cursor.sub,
                    cursor.pos,
                    at.saturating_sub(cursor.pos),
                    &mut cursor.next_term_pos,
                )
            {
                return Some(m);
            }
            cursor.advance_segment();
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
        let use_gnu = self.gnu_word_regexes.is_some() && !haystack.is_ascii();
        let mut cursor =
            GnuWordSegCursor::new(if use_gnu { haystack } else { &[] });
        let (mut last_end, mut last_match) = (at, None);
        while last_end <= haystack.len() {
            let opt_m = match (use_gnu, caps.as_deref_mut()) {
                (true, Some(c)) => match self
                    .find_next_gnu_word(&mut cursor, last_end)
                {
                    Some(m) if self.populate_gnu_captures(haystack, m, c) => {
                        Some(m)
                    }
                    _ => {
                        c.use_gnu = false;
                        None
                    }
                },
                (true, None) => self.find_next_gnu_word(&mut cursor, last_end),
                (false, Some(c)) => {
                    c.use_gnu = false;
                    let input =
                        Input::new(haystack).span(last_end..haystack.len());
                    self.regex
                        .as_ref()
                        .unwrap()
                        .search_captures(&input, c.captures_mut());
                    c.get(0)
                }
                (false, None) => self
                    .regex
                    .as_ref()
                    .unwrap()
                    .find(Input::new(haystack).span(last_end..haystack.len()))
                    .map(|rm| Match::new(rm.start(), rm.end())),
            };
            let Some(m) = opt_m else { break };
            match advance_empty_match(
                haystack,
                m,
                use_gnu,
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
        if self.gnu_word_regexes.is_some() && !haystack.is_ascii() {
            let mut cursor = GnuWordSegCursor::new(haystack);
            return Ok(self.find_next_gnu_word(&mut cursor, at));
        }
        let re = self.regex.as_ref().unwrap();
        let input = Input::new(haystack).span(at..haystack.len());
        Ok(re.find(input).map(|m| Match::new(m.start(), m.end())))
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
        if self.gnu_word_regexes.is_some() && !haystack.is_ascii() {
            let mut cursor = GnuWordSegCursor::new(haystack);
            let Some(m) = self.find_next_gnu_word(&mut cursor, at) else {
                caps.use_gnu = false;
                return Ok(false);
            };
            if caps.gnu_caps.is_some() {
                return Ok(self.populate_gnu_captures(haystack, m, caps));
            }
        }
        caps.use_gnu = false;
        let input = Input::new(haystack).span(at..haystack.len());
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
        if self.gnu_word_regexes.is_some() && !haystack.is_ascii() {
            let mut cursor = GnuWordSegCursor::new(haystack);
            return Ok(self
                .find_next_gnu_word(&mut cursor, at)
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
    fn find_candidate_line(
        &self,
        haystack: &[u8],
    ) -> Result<Option<LineMatchKind>, NoError> {
        if let Some(ref finder) = self.plain_literal {
            let nlen = finder.needle().len();
            return Ok(finder
                .find(haystack)
                .map(|off| LineMatchKind::Confirmed(off + nlen)));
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
