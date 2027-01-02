use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
};

use {
    grep_matcher::{Captures, LineTerminator, Match, Matcher},
    pcre2::bytes::{CaptureLocations, Regex, RegexBuilder},
};

use crate::error::Error;

#[inline]
fn is_gnu_grep_compat() -> bool {
    static COMPAT: OnceLock<bool> = OnceLock::new();
    *COMPAT.get_or_init(|| {
        std::env::var_os("ZRG_GNU_GREP_COMPAT").is_some_and(|v| v == "1")
    })
}

#[inline]
fn supports_inline_ascii_bsd() -> bool {
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        RegexBuilder::new().utf(true).ucp(true).build("(?aD)").is_ok()
    })
}

/// A builder for configuring the compilation of a PCRE2 regex.
#[derive(Clone, Debug)]
pub struct RegexMatcherBuilder {
    builder: RegexBuilder,
    case_smart: bool,
    multi_line: bool,
    dotall: bool,
    extended: bool,
    crlf: bool,
    line_terminator: Option<u8>,
    word: bool,
    fixed_strings: bool,
    whole_line: bool,
    utf: bool,
    ucp: bool,
    ascii_bsd: bool,
    gnu_record_term: u8,
}

/// Ensure `body` can be safely wrapped inside `(?:...)` without an unclosed
/// `\Q` or a trailing `(?x)` `# ...` comment swallowing the closing `)`.
fn close_pcre2_subpattern_for_group(
    body: &str,
    initial_extended: bool,
) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    if !initial_extended && !body.contains("(?") && !body.contains(r"\Q") {
        return Cow::Borrowed(body);
    }
    let b = body.as_bytes();
    let mut ext = initial_extended;
    let mut stack: Vec<bool> = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'\\' => {
                if b.get(i + 1) == Some(&b'Q') {
                    let Some(rel) = body[i + 2..].find(r"\E") else {
                        return Cow::Owned(format!(r"{body}\E"));
                    };
                    i += 4 + rel;
                } else if b.get(i + 1) == Some(&b'c') && i + 2 < b.len() {
                    i += 3;
                } else if i + 1 < b.len() {
                    i += 1 + body[i + 1..]
                        .chars()
                        .next()
                        .map_or(1, char::len_utf8);
                } else {
                    return Cow::Borrowed(body);
                }
            }
            b'[' => {
                i += 1 + usize::from(b.get(i + 1) == Some(&b'^'));
                if b.get(i) == Some(&b']') {
                    i += 1;
                }
                while i < b.len() {
                    if b[i] == b'\\' {
                        if b.get(i + 1) == Some(&b'Q') {
                            let Some(rel) = body[i + 2..].find(r"\E") else {
                                return Cow::Owned(format!(r"{body}\E"));
                            };
                            i += 4 + rel;
                        } else if i + 1 < b.len() {
                            i += 1 + body[i + 1..]
                                .chars()
                                .next()
                                .map_or(1, char::len_utf8);
                        } else {
                            return Cow::Borrowed(body);
                        }
                    } else if b[i] == b'['
                        && matches!(b.get(i + 1), Some(b':' | b'.' | b'='))
                    {
                        let d = b[i + 1];
                        i += 2;
                        while i + 1 < b.len()
                            && !(b[i] == d && b[i + 1] == b']')
                        {
                            i += 1;
                        }
                        i = (i + 2).min(b.len());
                    } else if b[i] == b']' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b'#' if ext => {
                let Some(rel_nl) = memchr::memchr(b'\n', &b[i + 1..]) else {
                    return Cow::Owned(format!("{body}\n"));
                };
                i += 1 + rel_nl + 1;
            }
            b'(' => {
                if b.get(i + 1) == Some(&b'*') {
                    let Some(rel) = memchr::memchr(b')', &b[i + 2..]) else {
                        return Cow::Borrowed(body);
                    };
                    i += 3 + rel;
                } else if b.get(i + 1) == Some(&b'?') {
                    let rest = &body[i + 2..];
                    if rest.starts_with('#') {
                        let Some(rel) = memchr::memchr(b')', &b[i + 3..])
                        else {
                            return Cow::Borrowed(body);
                        };
                        i += 4 + rel;
                    } else if rest.starts_with("P<")
                        || (rest.starts_with('<')
                            && !rest.starts_with("<=")
                            && !rest.starts_with("<!"))
                        || rest.starts_with('\'')
                    {
                        let off = if rest.starts_with("P<") { 2 } else { 1 };
                        let close =
                            if rest.starts_with('\'') { b'\'' } else { b'>' };
                        let Some(rel) =
                            memchr::memchr(close, &rest.as_bytes()[off..])
                        else {
                            return Cow::Borrowed(body);
                        };
                        stack.push(ext);
                        i += 2 + off + rel + 1;
                    } else if let Some(end_opt) = rest.find([')', ':'])
                        && rest.as_bytes()[..end_opt].iter().all(|&c| {
                            c == b'^' || c == b'-' || c.is_ascii_alphabetic()
                        })
                        && !(rest.starts_with('R') && end_opt == 1)
                    {
                        let opts = &rest.as_bytes()[..end_opt];
                        let mut new_ext = ext;
                        let mut neg = false;
                        for &c in opts {
                            match c {
                                b'^' => {
                                    new_ext = false;
                                    neg = false;
                                }
                                b'-' => neg = true,
                                b'x' => new_ext = !neg,
                                _ => {}
                            }
                        }
                        if rest.as_bytes()[end_opt] == b')' {
                            ext = new_ext;
                        } else {
                            stack.push(ext);
                            ext = new_ext;
                        }
                        i += 3 + end_opt;
                    } else {
                        stack.push(ext);
                        i += 2;
                    }
                } else {
                    stack.push(ext);
                    i += 1;
                }
            }
            b')' => {
                if let Some(prev) = stack.pop() {
                    ext = prev;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    Cow::Borrowed(body)
}

/// Peel leading PCRE2 start-of-pattern option verbs (`(*UTF)`, `(*UCP)`,
/// `(*LIMIT_MATCH=...)`, etc.) that PCRE2 requires to remain at offset 0.
fn split_leading_pcre2_option_verbs(pat: &str) -> (&str, &str) {
    let mut rest = pat;
    let mut split_idx = 0usize;
    while let Some(after_open) = rest.strip_prefix("(*") {
        let Some(close_rel) = after_open.find(')') else {
            break;
        };
        let token = &after_open[..close_rel];
        let is_opt_verb = matches!(
            token,
            "UTF"
                | "UTF8"
                | "UTF16"
                | "UTF32"
                | "UCP"
                | "CR"
                | "LF"
                | "CRLF"
                | "ANYCRLF"
                | "ANY"
                | "BSR_ANYCRLF"
                | "BSR_UNICODE"
                | "NO_START_OPT"
                | "NO_AUTO_POSSESS"
                | "NO_DOTSTAR_ANCHOR"
                | "NO_JIT"
                | "NO_STUDY"
                | "NOTEMPTY"
                | "NOTEMPTY_ATSTART"
        ) || token.starts_with("LIMIT_MATCH=")
            || token.starts_with("LIMIT_DEPTH=")
            || token.starts_with("LIMIT_HEAP=")
            || token.starts_with("LIMIT_RECURSION=");
        if !is_opt_verb {
            break;
        }
        let step = 2 + close_rel + 1;
        split_idx += step;
        rest = &rest[step..];
    }
    (&pat[..split_idx], rest)
}

impl RegexMatcherBuilder {
    /// Create a new matcher builder with a default configuration.
    pub fn new() -> RegexMatcherBuilder {
        RegexMatcherBuilder {
            builder: RegexBuilder::new(),
            case_smart: false,
            multi_line: false,
            dotall: false,
            extended: false,
            crlf: false,
            line_terminator: None,
            word: false,
            fixed_strings: false,
            whole_line: false,
            utf: false,
            ucp: false,
            ascii_bsd: false,
            gnu_record_term: b'\n',
        }
    }

    /// Compile the given pattern into a PCRE matcher using the current
    /// configuration.
    pub fn build(&self, pattern: &str) -> Result<RegexMatcher, Error> {
        self.build_many(&[pattern])
    }

    fn assemble_alt(
        &self,
        hoisted: &str,
        prefix: &str,
        bodies: Vec<String>,
        gnu_compat: bool,
    ) -> String {
        let alt = if bodies.is_empty() {
            r"[^\S\s]".to_string()
        } else {
            bodies.join("|")
        };
        if self.whole_line {
            if gnu_compat && self.gnu_record_term == 0 {
                format!(
                    r"{hoisted}{prefix}(?:\A|(?<=\x00)(?!\z))(?:{alt})(?=\x00|\z)"
                )
            } else {
                format!(r"{hoisted}{prefix}(?m:^)(?:{alt})(?m:$)")
            }
        } else if self.word {
            format!(r"{hoisted}{prefix}(?<!\w)(?:{alt})(?!\w)")
        } else if !hoisted.is_empty() || !prefix.is_empty() {
            format!("{hoisted}{prefix}{alt}")
        } else {
            alt
        }
    }

    /// Compile all of the given patterns into a single regex that matches when
    /// at least one of the patterns matches.
    pub fn build_many<P: AsRef<str>>(
        &self,
        patterns: &[P],
    ) -> Result<RegexMatcher, Error> {
        self.build_many_with(patterns, is_gnu_grep_compat())
    }

    fn build_many_with<P: AsRef<str>>(
        &self,
        patterns: &[P],
        gnu_compat: bool,
    ) -> Result<RegexMatcher, Error> {
        let mut builder = self.builder.clone();
        if self.case_smart
            && !patterns.iter().any(|p| {
                if self.fixed_strings {
                    p.as_ref().chars().any(|c| c.is_uppercase())
                } else {
                    has_uppercase_literal(p.as_ref())
                }
            })
        {
            builder.caseless(true);
        }
        // GNU `grep -P -w` only ever compiles the wrapped pattern, so one that
        // is invalid on its own, like `)(`, is accepted. `-x` rejects it.
        let gnu_word = gnu_compat && self.word && !self.whole_line;
        if gnu_compat && !self.fixed_strings && !gnu_word {
            let mut val_builder = builder.clone();
            val_builder.jit_if_available(false);
            for p in patterns {
                val_builder.build(p.as_ref()).map_err(Error::regex)?;
            }
        }
        let use_ascii_bsd = (self.ascii_bsd || gnu_compat)
            && !self.fixed_strings
            && supports_inline_ascii_bsd();
        let prefix = if use_ascii_bsd { "(?aD)" } else { "" };
        let mut hoisted_verbs = String::new();
        let mut pats = Vec::with_capacity(patterns.len());
        for p in patterns {
            let s = p.as_ref();
            if self.fixed_strings {
                pats.push(format!("(?:{})", pcre2::escape(s)));
            } else if (gnu_compat && !self.word)
                || (use_ascii_bsd && !gnu_word)
            {
                let (verbs, body) = split_leading_pcre2_option_verbs(s);
                hoisted_verbs.push_str(verbs);
                let safe_body =
                    close_pcre2_subpattern_for_group(body, self.extended);
                pats.push(format!("(?:{safe_body})"));
            } else if gnu_word && patterns.len() == 1 {
                // `assemble_alt` supplies the only group GNU puts around it,
                // so an unterminated `# comment` or `\Q...` inside `(?:PAT)`
                // must reject with exit 2 just like GNU grep.
                pats.push(s.to_owned());
            } else {
                let safe_s =
                    close_pcre2_subpattern_for_group(s, self.extended);
                pats.push(format!("(?:{safe_s})"));
            }
        }
        let singlepat =
            self.assemble_alt(&hoisted_verbs, prefix, pats, gnu_compat);
        log::trace!("final regex: {:?}", singlepat);
        let regex = builder.build(&singlepat).map_err(Error::regex)?;
        let names: HashMap<String, usize> = regex
            .capture_names()
            .iter()
            .enumerate()
            .filter_map(|(i, n)| n.as_ref().map(|s| (s.to_string(), i)))
            .collect();
        let gnu_utf8_compat = gnu_compat
            && (self.utf
                || self.ucp
                || hoisted_verbs.contains("(*UTF")
                || hoisted_verbs.contains("(*UCP)"));
        let gnu_no_bol = if gnu_utf8_compat && !self.whole_line {
            inject_notbol_on_caret(&singlepat).map(|pat| {
                Arc::new(GnuNoBol { builder, pat, regex: OnceLock::new() })
            })
        } else {
            None
        };
        // An empty `-w` match can sit on either side of a `\n` that precedes
        // invalid UTF-8, so a whole-buffer search may skip lines that match
        // on their own. The word look-arounds always hold on an empty
        // haystack, so this asks whether any pattern can match empty.
        let word_can_match_empty = self.word
            && !self.whole_line
            && regex.is_match(b"").unwrap_or(true);
        let line_terminator = self
            .effective_line_terminator(patterns, gnu_compat)
            .filter(|_| !word_can_match_empty);
        Ok(RegexMatcher {
            regex,
            names,
            line_terminator,
            gnu_utf8_compat,
            gnu_whole_line: self.whole_line,
            gnu_record_term: self.gnu_record_term,
            gnu_no_bol,
        })
    }

    fn effective_line_terminator<P: AsRef<str>>(
        &self,
        patterns: &[P],
        gnu_compat: bool,
    ) -> Option<LineTerminator> {
        let byte = self.line_terminator?;
        if gnu_compat || self.crlf || patterns.is_empty() {
            return None;
        }
        if self.fixed_strings {
            if patterns.iter().any(|p| p.as_ref().as_bytes().contains(&byte)) {
                return None;
            }
            if self.whole_line && byte != b'\n' {
                return None;
            }
            return Some(LineTerminator::byte(byte));
        }
        if !self.multi_line || self.dotall || self.extended || byte != b'\n' {
            return None;
        }
        patterns
            .iter()
            .all(|p| pcre2_pattern_is_single_line_safe(p.as_ref()))
            .then(|| LineTerminator::byte(byte))
    }

    /// Enables case insensitive matching (`i` flag).
    pub fn caseless(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.builder.caseless(yes);
        self
    }

    /// Whether to enable "smart case" or not.
    pub fn case_smart(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.case_smart = yes;
        self
    }

    /// Enables "dot all" matching (`s` flag).
    pub fn dotall(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.dotall = yes;
        self.builder.dotall(yes);
        self
    }

    /// Enable "extended" mode (`x` flag), ignoring unescaped whitespace/comments.
    pub fn extended(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.extended = yes;
        self.builder.extended(yes);
        self
    }

    /// Enable multiline matching mode (`m` flag).
    pub fn multi_line(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.multi_line = yes;
        self.builder.multi_line(yes);
        self
    }

    /// Set an ASCII line terminator for fast candidate-line search when the
    /// pattern and mode guarantee matches never cross or depend on newlines.
    pub fn line_terminator(
        &mut self,
        line_term: Option<u8>,
    ) -> &mut RegexMatcherBuilder {
        self.line_terminator = line_term;
        self
    }

    /// Set the record terminator byte (`\n` or `\0`) used under GNU `grep`
    /// invalid-UTF-8 PCRE2 compatibility mode.
    pub fn gnu_record_terminator(
        &mut self,
        term: u8,
    ) -> &mut RegexMatcherBuilder {
        self.gnu_record_term = term;
        self
    }

    /// Enable matching of CRLF as a line terminator.
    pub fn crlf(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.crlf = yes;
        self.builder.crlf(yes);
        self
    }

    /// Require that all matches occur on word boundaries.
    pub fn word(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.word = yes;
        self
    }

    /// Whether the patterns should be treated as literal strings or not.
    pub fn fixed_strings(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.fixed_strings = yes;
        self
    }

    /// Whether each pattern should match the entire line or not.
    pub fn whole_line(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.whole_line = yes;
        self
    }

    /// Enable Unicode matching mode (`PCRE2_UCP`, implies UTF mode).
    pub fn ucp(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.ucp = yes;
        self.builder.ucp(yes);
        self
    }

    /// Enable UTF matching mode (`PCRE2_UTF`).
    pub fn utf(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.utf = yes;
        self.builder.utf(yes);
        self
    }

    /// Restrict `\d` and `\D` to ASCII `[0-9]` / `[^0-9]` even when `ucp` is
    /// enabled (`PCRE2_EXTRA_ASCII_BSD` / `(?aD)`), matching GNU `grep -P`.
    pub fn ascii_bsd(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.ascii_bsd = yes;
        self
    }

    /// Deprecated no-op (`PCRE2_MATCH_INVALID_UTF` handles invalid UTF-8 safely).
    #[deprecated(
        since = "0.2.4",
        note = "now a no-op due to new PCRE2 features"
    )]
    pub fn disable_utf_check(&mut self) -> &mut RegexMatcherBuilder {
        self
    }

    /// Enable PCRE2's JIT and return an error if it's not available.
    pub fn jit(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.builder.jit(yes);
        self
    }

    /// Enable PCRE2's JIT if it's available.
    pub fn jit_if_available(&mut self, yes: bool) -> &mut RegexMatcherBuilder {
        self.builder.jit_if_available(yes);
        self
    }

    /// Set the maximum size of PCRE2's JIT stack, in bytes.
    pub fn max_jit_stack_size(
        &mut self,
        bytes: Option<usize>,
    ) -> &mut RegexMatcherBuilder {
        self.builder.max_jit_stack_size(bytes);
        self
    }
}

impl Default for RegexMatcherBuilder {
    fn default() -> RegexMatcherBuilder {
        RegexMatcherBuilder::new()
    }
}

#[inline]
fn is_invalid_utf8(bytes: &[u8]) -> bool {
    !bytes.is_ascii() && std::str::from_utf8(bytes).is_err()
}

#[derive(Debug)]
struct GnuNoBol {
    builder: RegexBuilder,
    pat: String,
    regex: OnceLock<Option<Regex>>,
}

/// Rewrite unescaped BOL `^` outside `[...]`, `\Q...\E`, `(?#...)`, and `(?^`
/// to `(?:(?<!\A)^)` so `PCRE2_NOTBOL` holds at offset 0 of a sliced subject
/// while `\A` continues to match offset 0.
fn inject_notbol_on_caret(pat: &str) -> Option<String> {
    if !pat.contains('^') {
        return None;
    }
    let b = pat.as_bytes();
    let mut out = String::with_capacity(pat.len() + 16);
    let (mut i, mut changed) = (0usize, false);
    while i < b.len() {
        match b[i] {
            b'\\' => {
                let end = if b.get(i + 1) == Some(&b'Q') {
                    pat[i + 2..].find(r"\E").map_or(b.len(), |p| i + 4 + p)
                } else if b.get(i + 1) == Some(&b'c') && i + 2 < b.len() {
                    i + 3
                } else {
                    (i + 1
                        + pat
                            .get(i + 1..)
                            .and_then(|s| s.chars().next())
                            .map_or(0, char::len_utf8))
                    .min(b.len())
                };
                out.push_str(&pat[i..end]);
                i = end;
            }
            b'[' => {
                let start = i;
                i += 1 + usize::from(b.get(i + 1) == Some(&b'^'));
                if b.get(i) == Some(&b']') {
                    i += 1;
                }
                while i < b.len() {
                    if b[i] == b'\\' {
                        i = if b.get(i + 1) == Some(&b'Q') {
                            pat[i + 2..]
                                .find(r"\E")
                                .map_or(b.len(), |p| i + 4 + p)
                        } else {
                            (i + 1
                                + pat
                                    .get(i + 1..)
                                    .and_then(|s| s.chars().next())
                                    .map_or(0, char::len_utf8))
                            .min(b.len())
                        };
                    } else if b[i] == b'['
                        && matches!(b.get(i + 1), Some(b':' | b'.' | b'='))
                    {
                        let d = b[i + 1];
                        i += 2;
                        while i + 1 < b.len()
                            && !(b[i] == d && b[i + 1] == b']')
                        {
                            i += 1;
                        }
                        i = (i + 2).min(b.len());
                    } else if b[i] == b']' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
                out.push_str(&pat[start..i]);
            }
            b'(' if b.get(i + 1) == Some(&b'?') => {
                if b.get(i + 2) == Some(&b'#') {
                    let start = i;
                    i += 3;
                    while i < b.len() && b[i] != b')' {
                        i += 1;
                    }
                    i = (i + 1).min(b.len());
                    out.push_str(&pat[start..i]);
                } else if b.get(i + 2) == Some(&b'^') {
                    out.push_str("(?^");
                    i += 3;
                } else {
                    out.push_str("(?");
                    i += 2;
                }
            }
            b'^' => {
                out.push_str(r"(?:(?<!\A)^)");
                changed = true;
                i += 1;
            }
            _ => {
                let ch = pat[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    changed.then_some(out)
}

/// An implementation of the `Matcher` trait using PCRE2.
#[derive(Clone, Debug)]
pub struct RegexMatcher {
    regex: Regex,
    names: HashMap<String, usize>,
    line_terminator: Option<LineTerminator>,
    gnu_utf8_compat: bool,
    gnu_whole_line: bool,
    gnu_record_term: u8,
    gnu_no_bol: Option<Arc<GnuNoBol>>,
}

/// A GNU-compat match inside a record holding invalid UTF-8: `mat` is relative
/// to `sub`, the record minus its leading invalid bytes at `subj_start`, and
/// `from` is the offset in `sub` the winning search started at.
struct GnuSubHit<'a> {
    re: &'a Regex,
    sub: &'a [u8],
    subj_start: usize,
    from: usize,
    mat: Match,
}

impl RegexMatcher {
    /// Create a new matcher from the given pattern using the default
    /// configuration.
    pub fn new(pattern: &str) -> Result<RegexMatcher, Error> {
        RegexMatcherBuilder::new().build(pattern)
    }

    /// Create a new line-oriented matcher (`(?m)` with `\n` line terminator).
    pub fn new_line_matcher(pattern: &str) -> Result<RegexMatcher, Error> {
        RegexMatcherBuilder::new()
            .multi_line(true)
            .line_terminator(Some(b'\n'))
            .build(pattern)
    }

    #[inline]
    fn gnu_record_bounds(&self, haystack: &[u8], at: usize) -> (usize, usize) {
        let term = self.gnu_record_term;
        let clamped = at.min(haystack.len());
        let rec_start =
            memchr::memrchr(term, &haystack[..clamped]).map_or(0, |i| i + 1);
        let rec_end = memchr::memchr(term, &haystack[rec_start..])
            .map_or(haystack.len(), |i| rec_start + i);
        (rec_start, rec_end)
    }

    #[inline]
    fn sub_regex(&self, suppress_bol: bool) -> &Regex {
        if suppress_bol
            && let Some(ref nb) = self.gnu_no_bol
            && let Some(re) = nb
                .regex
                .get_or_init(|| nb.builder.build(&nb.pat).ok())
                .as_ref()
        {
            return re;
        }
        &self.regex
    }

    fn find_at_gnu_invalid_utf8_raw<'a>(
        &'a self,
        rec: &'a [u8],
        local_from: usize,
    ) -> Result<Option<GnuSubHit<'a>>, Error> {
        if self.gnu_whole_line {
            return Ok(None);
        }
        let subj_start = rec
            .iter()
            .position(|&b| !matches!(b, 0x80..=0xC1 | 0xFE..=0xFF))
            .unwrap_or(rec.len());
        let sub = &rec[subj_start..];
        let re = self.sub_regex(subj_start > 0);
        let is_utf_or_offset_err = |code: i32| {
            (-23..=-3).contains(&code) || matches!(code, -32 | -33)
        };
        let mut start = local_from.saturating_sub(subj_start);
        let mut primary: Option<Match> = None;
        while start <= sub.len() {
            match re.find_at(sub, start) {
                Ok(Some(m)) => {
                    primary = Some(Match::new(m.start(), m.end()));
                    break;
                }
                Ok(None) => break,
                Err(ref err)
                    if is_utf_or_offset_err(err.code())
                        && start > 0
                        && start < sub.len() =>
                {
                    start += 1;
                }
                Err(ref err)
                    if is_utf_or_offset_err(err.code()) && start > 0 =>
                {
                    break;
                }
                Err(err) => return Err(Error::regex(err)),
            }
        }
        let mut fatal_err: Option<Error> = None;
        let won = probe_invalid_utf8_offsets(
            sub,
            start.saturating_add(1),
            &mut primary,
            |idx| {
                if fatal_err.is_some() {
                    return None;
                }
                match re.find_at(sub, idx) {
                    Ok(Some(m2)) => Some(Match::new(m2.start(), m2.end())),
                    Ok(None) => None,
                    Err(e) if is_utf_or_offset_err(e.code()) => None,
                    Err(e) => {
                        fatal_err = Some(Error::regex(e));
                        None
                    }
                }
            },
        );
        if let Some(err) = fatal_err {
            return Err(err);
        }
        Ok(primary.map(|mat| GnuSubHit {
            re,
            sub,
            subj_start,
            from: won.unwrap_or(start),
            mat,
        }))
    }
}

impl Matcher for RegexMatcher {
    type Captures = RegexCaptures;
    type Error = Error;

    fn find_at(
        &self,
        haystack: &[u8],
        at: usize,
    ) -> Result<Option<Match>, Error> {
        if self.gnu_utf8_compat && at <= haystack.len() {
            let (rec_start, rec_end) = self.gnu_record_bounds(haystack, at);
            let rec = &haystack[rec_start..rec_end];
            if is_invalid_utf8(rec) {
                return Ok(self
                    .find_at_gnu_invalid_utf8_raw(rec, at - rec_start)?
                    .map(|hit| hit.mat.offset(rec_start + hit.subj_start)));
            }
        }
        Ok(self
            .regex
            .find_at(haystack, at)
            .map_err(Error::regex)?
            .map(|m| Match::new(m.start(), m.end())))
    }

    fn new_captures(&self) -> Result<RegexCaptures, Error> {
        Ok(RegexCaptures::new(self.regex.capture_locations()))
    }

    fn capture_count(&self) -> usize {
        self.regex.captures_len()
    }

    fn capture_index(&self, name: &str) -> Option<usize> {
        self.names.get(name).copied()
    }

    fn line_terminator(&self) -> Option<LineTerminator> {
        self.line_terminator
    }

    fn try_find_iter<F, E>(
        &self,
        haystack: &[u8],
        mut matched: F,
    ) -> Result<Result<(), E>, Error>
    where
        F: FnMut(Match) -> Result<bool, E>,
    {
        if self.gnu_utf8_compat && is_invalid_utf8(haystack) {
            return self.try_find_iter_at(haystack, 0, matched);
        }
        for result in self.regex.find_iter(haystack) {
            let m = result.map_err(Error::regex)?;
            match matched(Match::new(m.start(), m.end())) {
                Ok(true) => continue,
                Ok(false) => return Ok(Ok(())),
                Err(err) => return Ok(Err(err)),
            }
        }
        Ok(Ok(()))
    }

    fn try_find_iter_at<F, E>(
        &self,
        haystack: &[u8],
        at: usize,
        mut matched: F,
    ) -> Result<Result<(), E>, Error>
    where
        F: FnMut(Match) -> Result<bool, E>,
    {
        let use_gnu_invalid =
            self.gnu_utf8_compat && is_invalid_utf8(haystack);
        let (mut last_end, mut last_match) = (at, None);
        while last_end <= haystack.len() {
            let opt_m = if use_gnu_invalid {
                self.find_at(haystack, last_end)?
            } else {
                self.regex
                    .find_at(haystack, last_end)
                    .map_err(Error::regex)?
                    .map(|m| Match::new(m.start(), m.end()))
            };
            let Some(m) = opt_m else { break };
            if m.is_empty() {
                let Some(next) = m.end().checked_add(1) else { break };
                last_end = next;
                if Some(m.end()) == last_match {
                    continue;
                }
            } else {
                last_end = m.end();
            }
            last_match = Some(m.end());
            match matched(m) {
                Ok(true) => {}
                Ok(false) => return Ok(Ok(())),
                Err(err) => return Ok(Err(err)),
            }
        }
        Ok(Ok(()))
    }

    fn captures_at(
        &self,
        haystack: &[u8],
        at: usize,
        caps: &mut RegexCaptures,
    ) -> Result<bool, Error> {
        if self.gnu_utf8_compat && at <= haystack.len() {
            let (rec_start, rec_end) = self.gnu_record_bounds(haystack, at);
            let rec = &haystack[rec_start..rec_end];
            if is_invalid_utf8(rec) {
                caps.offset = 0;
                if let Some(hit) =
                    self.find_at_gnu_invalid_utf8_raw(rec, at - rec_start)?
                    && hit
                        .re
                        .captures_read_at(&mut caps.locs, hit.sub, hit.from)
                        .ok()
                        .flatten()
                        .is_some()
                {
                    caps.offset = rec_start + hit.subj_start;
                    return Ok(true);
                }
                return Ok(false);
            }
        }
        caps.offset = 0;
        Ok(self
            .regex
            .captures_read_at(&mut caps.locs, haystack, at)
            .map_err(Error::regex)?
            .is_some())
    }
}

/// Represents the match offsets of each capturing group in a match.
#[derive(Clone, Debug)]
pub struct RegexCaptures {
    locs: CaptureLocations,
    offset: usize,
}

impl Captures for RegexCaptures {
    fn len(&self) -> usize {
        self.locs.len()
    }

    fn get(&self, i: usize) -> Option<Match> {
        self.locs
            .get(i)
            .map(|(s, e)| Match::new(s + self.offset, e + self.offset))
    }
}

impl RegexCaptures {
    pub(crate) fn new(locs: CaptureLocations) -> RegexCaptures {
        RegexCaptures { locs, offset: 0 }
    }
}

fn probe_invalid_utf8_offsets(
    sub: &[u8],
    lo: usize,
    best: &mut Option<Match>,
    mut probe: impl FnMut(usize) -> Option<Match>,
) -> Option<usize> {
    let mut limit = best.map_or(sub.len(), |b| b.start());
    if lo >= limit {
        return None;
    }
    // Decode from the sequence boundary at or before `lo` rather than from 0:
    // a non-continuation byte always starts a new sequence, and a byte with
    // three continuation bytes before it can never be part of a valid one.
    let mut p = lo;
    while p > 0 && lo - p < 3 && (sub[p] & 0xC0) == 0x80 {
        p -= 1;
    }
    let mut won: Option<usize> = None;
    for chunk in sub[p..].utf8_chunks() {
        p += chunk.valid().len();
        for _ in 0..chunk.invalid().len() {
            if p >= limit {
                return won;
            }
            if p >= lo
                && let Some(m2) = probe(p)
                && best.is_none_or(|b| {
                    m2.start() < b.start()
                        || (m2.start() == b.start() && m2.end() < b.end())
                })
            {
                *best = Some(m2);
                won = Some(p);
                limit = m2.start();
                if m2.start() <= p {
                    return won;
                }
            }
            p += 1;
        }
    }
    won
}

/// Conservatively returns `true` only when a PCRE2 pattern compiled with
/// `multi_line(true)`, `!dotall`, `!crlf`, and `!extended` cannot match `\n`
/// and cannot observe cross-line context (no negated/POSIX classes, `\s`/`\D`/
/// `\W`/`\v`/`\R`, haystack anchors `\A`/`\Z`/`\z`, inline mode switches, or
/// lookarounds).
fn pcre2_pattern_is_single_line_safe(pat: &str) -> bool {
    let b = pat.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            0..=0x1f if b[i] != b'\t' => return false,
            b'\\' => {
                let Some(&esc) = b.get(i + 1) else {
                    return false;
                };
                if esc.is_ascii_digit()
                    && (esc == b'0'
                        || b.get(i + 2).is_some_and(u8::is_ascii_digit))
                {
                    return false;
                }
                let ok = matches!(
                    esc,
                    b'd' | b'w'
                        | b'h'
                        | b'b'
                        | b'B'
                        | b't'
                        | b'a'
                        | b'e'
                        | b'f'
                        | b' '
                        | b'1'..=b'9'
                ) || esc.is_ascii_punctuation();
                if !ok {
                    return false;
                }
                i += 2;
            }
            b'[' => {
                i += 1;
                if b.get(i) == Some(&b'^') {
                    return false;
                }
                let bracket_start = i;
                let mut prev_plain: Option<u8> = None;
                if b.get(i) == Some(&b']') {
                    prev_plain = Some(b']');
                    i += 1;
                }
                let mut closed = false;
                while i < b.len() {
                    match b[i] {
                        0..=0x1f => return false,
                        b'[' if matches!(
                            b.get(i + 1),
                            Some(b':' | b'.' | b'=')
                        ) =>
                        {
                            return false;
                        }
                        b'\\' => {
                            let Some(&esc) = b.get(i + 1) else {
                                return false;
                            };
                            let ok = matches!(
                                esc,
                                b'd' | b'w'
                                    | b'h'
                                    | b'b'
                                    | b't'
                                    | b'a'
                                    | b'e'
                                    | b'f'
                                    | b' '
                            ) || esc.is_ascii_punctuation();
                            if !ok {
                                return false;
                            }
                            prev_plain = None;
                            i += 2;
                        }
                        b']' => {
                            i += 1;
                            closed = true;
                            break;
                        }
                        b'-' => {
                            if i == bracket_start
                                || b.get(i + 1) == Some(&b']')
                            {
                                prev_plain = None;
                                i += 1;
                            } else {
                                let Some(lo) = prev_plain else {
                                    return false;
                                };
                                let Some(&hi) = b.get(i + 1) else {
                                    return false;
                                };
                                if !(0x20..=0x7e).contains(&hi)
                                    || matches!(hi, b'\\' | b'[')
                                    || lo > hi
                                {
                                    return false;
                                }
                                prev_plain = None;
                                i += 2;
                            }
                        }
                        c => {
                            prev_plain =
                                (0x20..=0x7e).contains(&c).then_some(c);
                            i += 1;
                        }
                    }
                }
                if !closed {
                    return false;
                }
            }
            b'(' => {
                if b.get(i + 1) == Some(&b'*') {
                    return false;
                }
                if b.get(i + 1) == Some(&b'?') {
                    let rest = &b[i + 2..];
                    if rest.starts_with(b":") || rest.starts_with(b">") {
                        i += 3;
                        continue;
                    }
                    if rest.starts_with(b"P<")
                        || (rest.starts_with(b"<")
                            && !rest.starts_with(b"<=")
                            && !rest.starts_with(b"<!"))
                        || rest.starts_with(b"'")
                    {
                        let off = if rest.starts_with(b"P<") { 2 } else { 1 };
                        let close =
                            if rest.starts_with(b"'") { b'\'' } else { b'>' };
                        let Some(rel) =
                            rest[off..].iter().position(|&c| c == close)
                        else {
                            return false;
                        };
                        i += 2 + off + rel + 1;
                        continue;
                    }
                    // Inline caseless toggles `(?i)`, `(?-i)`, `(?i:...`, `(?-i:...` cannot match `\n`.
                    let flag_end = rest
                        .iter()
                        .position(|&c| matches!(c, b')' | b':'))
                        .filter(|&end| {
                            end > 0
                                && rest[..end]
                                    .iter()
                                    .all(|&c| matches!(c, b'i' | b'-'))
                        });
                    if let Some(end) = flag_end {
                        i += 2 + end + 1;
                        continue;
                    }
                    return false;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    true
}

/// Determine whether the pattern contains an uppercase literal character.
fn has_uppercase_literal(pattern: &str) -> bool {
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            chars.next();
        } else if c.is_uppercase() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use grep_matcher::LineMatchKind;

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
    fn gnu_word_wraps_before_compiling() {
        let build = |patterns: &[&str], word, gnu_compat| {
            RegexMatcherBuilder::new()
                .word(word)
                .build_many_with(patterns, gnu_compat)
        };
        let find = |m: &RegexMatcher, hay: &[u8]| {
            m.find(hay).unwrap().map(|m| (m.start(), m.end()))
        };

        // `(?<!\w)(?:)([[:space:]])(?!\w)`
        let m = build(&[")([[:space:]]"], true, true).unwrap();
        assert_eq!(find(&m, b"ab   cd"), Some((3, 4)));
        assert_eq!(find(&m, b"ab  cd"), None);

        // `(?<!\w)(?:a)|(b)(?!\w)`
        let m = build(&["a)|(b"], true, true).unwrap();
        assert_eq!(find(&m, b"xa ax"), Some((3, 4)));
        assert_eq!(find(&m, b"xb"), Some((1, 2)));
        assert_eq!(find(&m, b"bx xa"), None);

        // Each of several patterns keeps a group of its own.
        let m = build(&["a)|(b", "c"], true, true).unwrap();
        assert_eq!(find(&m, b"xc c"), Some((3, 4)));

        // Unwrapped patterns must still be valid by themselves.
        assert!(build(&[")([[:space:]]"], false, true).is_err());
        assert!(build(&["a)|(b"], false, true).is_err());
        assert!(
            RegexMatcherBuilder::new()
                .word(true)
                .whole_line(true)
                .build_many_with(&["a)|(b"], true)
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
    fn case_smart() {
        let matcher =
            RegexMatcherBuilder::new().case_smart(true).build(r"abc").unwrap();
        assert!(matcher.is_match(b"ABC").unwrap());

        let matcher =
            RegexMatcherBuilder::new().case_smart(true).build(r"aBc").unwrap();
        assert!(!matcher.is_match(b"ABC").unwrap());
    }

    #[test]
    fn candidate_lines() {
        let matcher = RegexMatcherBuilder::new().build(r"\wfoo\s").unwrap();
        let m = matcher.find_candidate_line(b"afoo ").unwrap().unwrap();
        assert!(matches!(m, LineMatchKind::Confirmed(_)));
    }

    #[test]
    fn notbol_caret_rewrite_and_line_terminator_safety() {
        assert_eq!(inject_notbol_on_caret(r"\Afoo"), None);
        assert_eq!(
            inject_notbol_on_caret(r"^foo|[^^]|\^|\Q^bar\E|(?#^)|(?^i:^baz)"),
            Some(r"(?:(?<!\A)^)foo|[^^]|\^|\Q^bar\E|(?#^)|(?^i:(?:(?<!\A)^)baz)".to_string())
        );

        assert_eq!(
            RegexMatcher::new(r"foo\d+").unwrap().line_terminator(),
            None
        );
        assert_eq!(
            RegexMatcher::new_line_matcher(r"^foo_\d+$")
                .unwrap()
                .line_terminator(),
            Some(LineTerminator::byte(b'\n')),
        );
        for unsafe_pat in
            [r"foo\s+bar", r"[^a]+", r"\Afoo", r".*o(?!.*\s)", "a\nb"]
        {
            assert_eq!(
                RegexMatcher::new_line_matcher(unsafe_pat)
                    .unwrap()
                    .line_terminator(),
                None
            );
        }
        assert_eq!(
            RegexMatcherBuilder::new()
                .multi_line(true)
                .dotall(true)
                .line_terminator(Some(b'\n'))
                .build(r"foo.+bar")
                .unwrap()
                .line_terminator(),
            None,
        );
        assert_eq!(
            RegexMatcherBuilder::new()
                .multi_line(true)
                .crlf(true)
                .line_terminator(Some(b'\n'))
                .build(r"foo$")
                .unwrap()
                .line_terminator(),
            None,
        );
        assert_eq!(
            RegexMatcherBuilder::new()
                .fixed_strings(true)
                .line_terminator(Some(b'\n'))
                .build("literal needle")
                .unwrap()
                .line_terminator(),
            Some(LineTerminator::byte(b'\n')),
        );
    }

    #[test]
    fn ascii_bsd_restricts_digits_while_preserving_ucp_words() {
        if !super::supports_inline_ascii_bsd() {
            return;
        }
        let m = RegexMatcherBuilder::new()
            .utf(true)
            .ucp(true)
            .ascii_bsd(true)
            .build(r"\d+")
            .unwrap();
        assert!(m.is_match(b"7").unwrap());
        assert!(!m.is_match("\u{0662}".as_bytes()).unwrap());

        let m_non_digit = RegexMatcherBuilder::new()
            .utf(true)
            .ucp(true)
            .ascii_bsd(true)
            .build(r"^\D+$")
            .unwrap();
        assert!(m_non_digit.is_match("\u{0662}".as_bytes()).unwrap());
        assert!(!m_non_digit.is_match(b"7").unwrap());

        let m_word = RegexMatcherBuilder::new()
            .utf(true)
            .ucp(true)
            .ascii_bsd(true)
            .word(true)
            .build(r"\w+")
            .unwrap();
        assert!(m_word.is_match("café".as_bytes()).unwrap());

        let m_ext_comment = RegexMatcherBuilder::new()
            .utf(true)
            .ucp(true)
            .ascii_bsd(true)
            .build(r"(?x)\d # \d")
            .unwrap();
        assert!(m_ext_comment.is_match(b"7").unwrap());
        assert!(!m_ext_comment.is_match("\u{0662}".as_bytes()).unwrap());

        let m_unclosed_q = RegexMatcherBuilder::new()
            .utf(true)
            .ucp(true)
            .ascii_bsd(true)
            .build(r"\Qa+b")
            .unwrap();
        assert!(m_unclosed_q.is_match(b"a+b").unwrap());

        for cross_nl_pat in [r"foo\12bar", r"foo[\t-~]bar", r"foo[\t- ]bar"] {
            assert!(
                !super::pcre2_pattern_is_single_line_safe(cross_nl_pat),
                "{cross_nl_pat}"
            );
            let m_safe = RegexMatcherBuilder::new()
                .utf(true)
                .ucp(true)
                .multi_line(true)
                .line_terminator(Some(b'\n'))
                .build(cross_nl_pat)
                .unwrap();
            assert!(
                grep_matcher::Matcher::line_terminator(&m_safe).is_none(),
                "{cross_nl_pat}"
            );
        }
        for line_safe_pat in
            [r"[a-zA-Z0-9_-]+", r"(a)\1", r"[ -~]+", r"[-a-z]+", r"[a-z-]+"]
        {
            assert!(
                super::pcre2_pattern_is_single_line_safe(line_safe_pat),
                "{line_safe_pat}"
            );
        }

        let m_nul_x = RegexMatcherBuilder::new()
            .whole_line(true)
            .gnu_record_terminator(b'\0')
            .build_many_with(&["foo"], true)
            .unwrap();
        assert!(!m_nul_x.is_match(b"foo\nbar\0").unwrap());
        assert!(!m_nul_x.is_match(b"bar\nfoo\0").unwrap());
        assert!(m_nul_x.is_match(b"bar\0foo\0").unwrap());
        assert!(m_nul_x.is_match(b"bar\0foo").unwrap());

        let m_nul_empty = RegexMatcherBuilder::new()
            .whole_line(true)
            .gnu_record_terminator(b'\0')
            .build_many_with(&[""], true)
            .unwrap();
        assert!(!m_nul_empty.is_match(b"foo\0").unwrap());
        assert!(m_nul_empty.is_match(b"\0").unwrap());
        assert!(m_nul_empty.is_match(b"").unwrap());
    }
}
