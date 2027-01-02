/// The character starting at byte offset `i` of `s`, plus its UTF-8 length.
#[inline]
fn char_at(s: &str, i: usize) -> Option<(char, usize)> {
    let c = s.get(i..)?.chars().next()?;
    Some((c, c.len_utf8()))
}

/// Byte offset just past the character at `i`, i.e. past an escape's operand.
#[inline]
fn after_char(s: &str, i: usize) -> Option<usize> {
    char_at(s, i).map(|(_, len)| i + len)
}

fn find_bracket_close(s: &str, start: usize, is_glob: bool) -> Option<usize> {
    let (b, n) = (s.as_bytes(), s.len());
    let mut i = start
        + 1
        + usize::from(start + 1 < n && (b[start + 1] == b'^' || (is_glob && b[start + 1] == b'!')));
    i += usize::from(b.get(i) == Some(&b']'));
    while i < n {
        if is_glob && b[i] == b'\\' {
            i = after_char(s, i + 1)?;
        } else if !is_glob
            && b[i] == b'['
            && let Some(&d @ (b':' | b'.' | b'=')) = b.get(i + 1)
        {
            i += 4 + b.get(i + 2..)?.windows(2).position(|w| w == [d, b']'])?;
        } else if b[i] == b']' {
            return Some(i + 1);
        } else {
            i += 1;
        }
    }
    None
}

/// What glibc also decodes as one character in UTF-8 locales: the sequences for code points past
/// U+10FFFF that UTF-8 once had. A negated bracket expression matches those; for `.`, see
/// `Rendering`.
const PAST_UNICODE: &str = r"(?-u:\xF4[\x90-\xBF][\x80-\xBF]{2}|[\xF5-\xF7][\x80-\xBF]{3}|\xF8[\x88-\xBF][\x80-\xBF]{3}|[\xF9-\xFB][\x80-\xBF]{4}|\xFC[\x84-\xBF][\x80-\xBF]{4}|\xFD[\x80-\xBF]{5})";

/// Surrogates, which glibc's matcher takes for a `.` if it can work on bytes.
const SURROGATE: &str = r"(?-u:\xED[\xA0-\xBF][\x80-\xBF])";

// Marks in a translated pattern, for `render`. No argument can contain a NUL byte.
/// An unescaped `.`.
pub(crate) const DOT: &str = "\0d";
/// Before and after a negated bracket expression. Not used in the C locale, nor are those below.
pub(crate) const NEGATED: &str = "\0n";
const NEGATED_END: &str = "\0m";
/// Before and after a bracket expression with a range other than of digits.
pub(crate) const RANGE: &str = "\0r";
const RANGE_END: &str = "\0q";
/// A positive digit-only range bracket in a collated UTF-8 locale (needs `regexec` only under `-o`).
pub(crate) const DIGIT_RANGE: &str = "\0D";
/// A bracket expression that glibc cannot match bytewise, for another reason than the above.
pub(crate) const WIDE: &str = "\0w";
/// Before and after a locale-collated or non-ASCII `-i` bracket needing `GnuPosixRegex` on non-ASCII lines.
pub(crate) const LOCALE: &str = "\0l";
const LOCALE_END: &str = "\0L";
/// Cross-category ASCII range in a collated locale (e.g. `[ -~]`), needing `GnuPosixRegex` on all lines.
pub(crate) const CROSS_LOCALE: &str = "\0c";
const CROSS_LOCALE_END: &str = "\0C";
/// Backreference (`\1`..`\9`), verified on candidate lines by `GnuPosixRegex`.
pub(crate) const BACKREF: &str = "\0R";
/// Non-ASCII character under `-i` outside a bracket expression.
pub(crate) const ICASE_NON_ASCII: &str = "\0I";
const ICASE_NON_ASCII_END: &str = "\0i";
/// Zero-width marker that `GnuPosixRegex` is also required on pure-ASCII lines.
pub(crate) const ASCII_NEEDS_POSIX: &str = "\0A";
/// GNU word/space shorthand escapes in UTF-8 locales (`\s`, `\S`, `\w`, `\W`, `\b`, `\B`, `\<`, `\>`).
pub(crate) const GNU_S: &str = "\0s";
pub(crate) const GNU_NS: &str = "\0S";
pub(crate) const GNU_W: &str = "\0u";
pub(crate) const GNU_NW: &str = "\0U";
pub(crate) const GNU_B: &str = "\0b";
pub(crate) const GNU_NB: &str = "\0B";
pub(crate) const GNU_LT: &str = "\0<";
pub(crate) const GNU_GT: &str = "\0>";

pub(crate) const POSIX_ENGINE_MARKS: &[&str] = &[
    LOCALE,
    CROSS_LOCALE,
    BACKREF,
    ICASE_NON_ASCII,
    GNU_S,
    GNU_NS,
    GNU_W,
    GNU_NW,
    GNU_B,
    GNU_NB,
    GNU_LT,
    GNU_GT,
];

/// How to spell what `.` and some bracket expressions match.
///
/// In UTF-8 locales GNU grep has two matchers, which disagree on invalid UTF-8. Its DFA only takes
/// valid characters for a `.`, and leaves negated bracket expressions, ranges and `-w` to glibc's
/// matcher, which also finds the spans for `-o` and takes whatever glibc decodes for a `.`. But the
/// DFA has a say in all of that: it first rules out the lines that do not match the pattern with
/// each bracket expression it does not support replaced by "anything".
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rendering {
    Dfa,
    DfaSuperset,
    Glibc {
        bytewise: bool,
    },
    #[cfg_attr(any(not(unix), target_os = "illumos", target_os = "solaris"), allow(dead_code))]
    NonAsciiSuperset,
}

fn strip_non_ascii_from_bracket(bracket: &str) -> String {
    let was_negated = bracket.starts_with("[^");
    let stripped: String = bracket.chars().filter(char::is_ascii).collect();
    if !was_negated && stripped.starts_with("[^") {
        let mut fixed = String::with_capacity(stripped.len() + 1);
        fixed.push_str(r"[\^");
        fixed.push_str(&stripped[2..]);
        return fixed;
    }
    stripped
}

fn render_locale_bracket(bracket: &str, how: Rendering, out: &mut String) {
    match how {
        Rendering::DfaSuperset => out.push_str("(?:(?-u:.)*)"),
        Rendering::NonAsciiSuperset => {
            if bracket.contains(['\u{0130}', '\u{0131}', '\u{017F}', '\u{212A}']) {
                out.push_str("(?:(?-u:.)+)");
                return;
            }
            let ab = strip_non_ascii_from_bracket(bracket);
            match ab.as_str() {
                "[]" => out.push_str(r"(?:(?-u:[\x80-\xFF])+)"),
                "[^]" => out.push_str("(?:(?-u:.)+)"),
                _ => out.extend(["(?:(?-u:", &ab, r")|(?-u:[\x80-\xFF])+)"]),
            }
        }
        Rendering::Dfa | Rendering::Glibc { .. } => {
            let ab = strip_non_ascii_from_bracket(bracket);
            match ab.as_str() {
                "[]" => out.push_str("[a&&b]"),
                "[^]" => out.push_str(r"(?-u:[\x00-\x7F])"),
                _ => out.extend(["(?-u:", &ab, ")"]),
            }
        }
    }
}

/// Replaces the marks in `marked`, the translation of one pattern.
pub(crate) fn render(marked: &str, how: Rendering) -> String {
    let superset = how == Rendering::DfaSuperset;
    let mut out = String::with_capacity(marked.len());
    let mut parts = marked.split('\0');
    out.push_str(parts.next().unwrap_or(""));
    for part in parts {
        let (mark, rest) = part.split_at(1);
        let skip = matches!(mark, "l" | "c" | "I") || (superset && matches!(mark, "n" | "r"));
        match (mark, how) {
            ("d", Rendering::Glibc { bytewise: true }) => {
                out.extend(["(?:.|", PAST_UNICODE, "|", SURROGATE, ")"]);
            }
            ("d", Rendering::Glibc { .. }) => out.extend(["(?:.|", PAST_UNICODE, ")"]),
            ("d", Rendering::NonAsciiSuperset) => out.push_str(r"(?:.|(?-u:[\x80-\xFF]))"),
            ("d", _) => out.push('.'),
            ("n" | "r" | "c", Rendering::DfaSuperset) => out.push_str("(?:(?-u:.)*)"),
            ("c", _) => out.push_str("(?:(?-u:.)+)"),
            ("R", _) => out.push_str("(?:(?-u:.)*)"),
            ("n", _) => out.push_str("(?:"),
            ("m", Rendering::Dfa | Rendering::Glibc { .. }) => {
                out.extend(["|", PAST_UNICODE, ")"]);
            }
            ("m", Rendering::NonAsciiSuperset) => out.push_str(r"|(?-u:[\x80-\xFF])+)"),
            ("l", _) => render_locale_bracket(rest, how, &mut out),
            ("I", Rendering::DfaSuperset) => out.push_str("(?:(?-u:.)*)"),
            ("I", Rendering::NonAsciiSuperset) => match rest {
                "\u{0130}" | "\u{0131}" => out.push_str(r"(?:(?-u:[iI])|(?-u:[\x80-\xFF])+)"),
                "\u{017F}" => out.push_str(r"(?:(?-u:[sS])|(?-u:[\x80-\xFF])+)"),
                "\u{212A}" => out.push_str(r"(?:(?-u:[kK])|(?-u:[\x80-\xFF])+)"),
                _ => out.push_str(r"(?:(?-u:[\x80-\xFF])+)"),
            },
            ("I", _) => out.extend(["(?-i:", rest, ")"]),
            ("s" | "S" | "u" | "U", Rendering::DfaSuperset) => out.push_str("(?:(?-u:.)*)"),
            ("s", Rendering::NonAsciiSuperset) => {
                out.push_str(r"(?:(?-u:[\t\n\x0B\x0C\r ])|(?-u:[\x80-\xFF])+)");
            }
            ("s", _) => out.push_str(r"(?-u:[\t\n\x0B\x0C\r ])"),
            ("S", Rendering::NonAsciiSuperset) => {
                out.push_str(r"(?:(?-u:[^\t\n\x0B\x0C\r ])|(?-u:[\x80-\xFF])+)");
            }
            ("S", _) => out.push_str(r"(?-u:[^\t\n\x0B\x0C\r ])"),
            ("u", Rendering::NonAsciiSuperset) => {
                out.push_str(r"(?:(?-u:[0-9A-Za-z_])|(?-u:[\x80-\xFF])+)");
            }
            ("u", _) => out.push_str("(?-u:[0-9A-Za-z_])"),
            ("U", Rendering::NonAsciiSuperset) => {
                out.push_str(r"(?:(?-u:[^0-9A-Za-z_])|(?-u:[\x80-\xFF])+)");
            }
            ("U", _) => out.push_str("(?-u:[^0-9A-Za-z_])"),
            ("b", Rendering::Dfa | Rendering::Glibc { .. }) => out.push_str(r"(?-u:\b)"),
            ("B", Rendering::Dfa | Rendering::Glibc { .. }) => out.push_str(r"(?-u:\B)"),
            ("<", Rendering::Dfa | Rendering::Glibc { .. }) => out.push_str(r"(?-u:\b{start})"),
            (">", Rendering::Dfa | Rendering::Glibc { .. }) => out.push_str(r"(?-u:\b{end})"),
            _ => {}
        }
        if !skip {
            out.push_str(rest);
        }
    }
    out
}

fn posix_class_ascii_spec(cls: &str) -> Option<&'static str> {
    match cls {
        "alnum" => Some("0-9A-Za-z"),
        "alpha" => Some("A-Za-z"),
        "blank" => Some(r"\x09\x20"),
        "cntrl" => Some(r"\x00-\x1F\x7F"),
        "digit" => Some("0-9"),
        "graph" => Some(r"\x21-\x7E"),
        "lower" => Some("a-z"),
        "print" => Some(r"\x20-\x7E"),
        "punct" => Some(r"\x21-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E"),
        "space" => Some(r"\x09-\x0D\x20"),
        "upper" => Some("A-Z"),
        "xdigit" => Some("0-9A-Fa-f"),
        _ => None,
    }
}

/// Copies the bracket expression at `start`, returning where it ends. `allow_classes` is only set
/// in the C locale, where characters are bytes.
fn copy_bracket_expr(
    pat: &str,
    start: usize,
    out: &mut String,
    allow_classes: bool,
    allow_ranges: bool,
    icase: bool,
) -> Option<usize> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Start,
        Single(char),
        Dash(char),
        Atom,
    }

    let end = find_bracket_close(pat, start, false)?;
    let (mut body, mut state) = (&pat[start + 1..end - 1], State::Start);
    if body.len() >= 3 && body.starts_with(':') && body.ends_with(':') {
        return None;
    }
    let negated = body.starts_with('^');
    let non_ascii = !body.is_ascii();
    let (from, mut has_range, mut only_digit_ranges) = (out.len(), false, true);
    let (mut has_wide, mut has_locale, mut has_cross_range) = (non_ascii, false, false);
    out.push('[');
    if let Some(r) = body.strip_prefix('^') {
        out.push('^');
        body = r;
    }
    if let Some(r) = body.strip_prefix(']') {
        out.push_str(r"\]");
        state = State::Single(']');
        body = r;
    }
    while !body.is_empty() {
        if let Some(after) = body.strip_prefix("[.") {
            let (elem, rest) = after.split_once(".]")?;
            if elem.len() != 1 || !elem.is_ascii() {
                return None;
            }
            let c = elem.as_bytes()[0] as char;
            body = rest;
            if let State::Dash(s) = state {
                if !s.is_ascii()
                    || s > c
                    || (icase && s.to_ascii_uppercase() > c.to_ascii_uppercase())
                {
                    return None;
                }
                if !allow_ranges {
                    let is_digit = s.is_ascii_digit() && c.is_ascii_digit();
                    let intra_alpha = (s.is_ascii_lowercase() && c.is_ascii_lowercase())
                        || (s.is_ascii_uppercase() && c.is_ascii_uppercase());
                    if !(is_digit || intra_alpha) {
                        if cfg!(all(unix, not(target_os = "illumos"), not(target_os = "solaris"))) {
                            has_cross_range = true;
                        } else {
                            return None;
                        }
                    } else if negated || !is_digit {
                        if cfg!(not(unix)) {
                            return None;
                        }
                        has_locale = true;
                    }
                }
                only_digit_ranges &= s.is_ascii_digit() && c.is_ascii_digit();
                state = State::Atom;
            } else {
                state = State::Single(c);
            }
            if matches!(c, '[' | ']' | '\\' | '^' | '&' | '~' | '-') {
                out.push('\\');
            }
            out.push(c);
            continue;
        }
        if let Some(after) = body.strip_prefix("[=") {
            if !allow_classes || matches!(state, State::Dash(_)) {
                return None;
            }
            let (elem, rest) = after.split_once("=]")?;
            if elem.len() != 1 || !elem.is_ascii() || (rest.starts_with('-') && rest.len() > 1) {
                return None;
            }
            let c = elem.as_bytes()[0] as char;
            if matches!(c, '[' | ']' | '\\' | '^' | '&' | '~' | '-') {
                out.push('\\');
            }
            out.push(c);
            (state, body) = (State::Atom, rest);
            continue;
        }
        if let Some(after) = body.strip_prefix("[:") {
            let (cls, rest) = after.split_once(":]")?;
            let spec = posix_class_ascii_spec(cls)?;
            if matches!(state, State::Dash(_)) {
                return None;
            }
            if allow_classes {
                out.push_str("[:");
                out.push_str(cls);
                out.push_str(":]");
            } else if matches!(cls, "digit" | "xdigit") {
                out.push_str(spec);
                has_wide = true;
            } else if cfg!(unix) {
                out.push_str(spec);
                has_locale = true;
            } else {
                return None;
            }
            (state, body) = (State::Atom, rest);
            continue;
        }
        if icase && allow_classes && body.starts_with(r"\-") {
            return None;
        }
        let mut chars = body.chars();
        let c = chars.next()?;
        body = chars.as_str();
        if c == '-' && !matches!(state, State::Dash(_)) {
            match state {
                State::Start if !body.is_empty() => {
                    out.push_str(r"\-");
                    state = State::Single('-');
                }
                _ if state == State::Start || body.is_empty() => {
                    out.push_str(r"\-");
                    state = State::Atom;
                }
                State::Single(s) => {
                    out.push('-');
                    state = State::Dash(s);
                    has_range = true;
                }
                _ => return None,
            }
        } else {
            if let State::Dash(s) = state {
                if !s.is_ascii()
                    || !c.is_ascii()
                    || s > c
                    || (icase && s.to_ascii_uppercase() > c.to_ascii_uppercase())
                {
                    return None;
                }
                if !allow_ranges {
                    let is_digit = s.is_ascii_digit() && c.is_ascii_digit();
                    let intra_alpha = (s.is_ascii_lowercase() && c.is_ascii_lowercase())
                        || (s.is_ascii_uppercase() && c.is_ascii_uppercase());
                    if !(is_digit || intra_alpha) {
                        if cfg!(all(unix, not(target_os = "illumos"), not(target_os = "solaris"))) {
                            has_cross_range = true;
                        } else {
                            return None;
                        }
                    } else if negated || !is_digit {
                        if cfg!(not(unix)) {
                            return None;
                        }
                        has_locale = true;
                    }
                }
                only_digit_ranges &= s.is_ascii_digit() && c.is_ascii_digit();
                state = State::Atom;
            } else {
                state = State::Single(c);
            }
            if matches!(c, '[' | '\\' | '&' | '~' | '-') {
                out.push('\\');
            }
            out.push(c);
        }
    }
    out.push(']');
    if !allow_classes {
        let (before, after) = if has_cross_range {
            ("\0A\0c", CROSS_LOCALE_END)
        } else if has_locale {
            (LOCALE, LOCALE_END)
        } else if negated {
            (NEGATED, NEGATED_END)
        } else if !only_digit_ranges {
            (RANGE, RANGE_END)
        } else if has_range && !allow_ranges {
            (DIGIT_RANGE, "")
        } else if has_range || has_wide {
            (WIDE, "")
        } else {
            ("", "")
        };
        out.insert_str(from, before);
        out.push_str(after);
    }
    Some(end)
}

fn scan_outside_brackets(s: &str, is_glob: bool, mut on_outside: impl FnMut(u8) -> bool) -> bool {
    let (b, mut i) = (s.as_bytes(), 0);
    while i < b.len() {
        match b[i] {
            b'\\' => {
                let Some(next) = after_char(s, i + 1) else {
                    return is_glob;
                };
                i = next;
            }
            b'[' => {
                let Some(next) = find_bracket_close(s, i, is_glob) else {
                    return is_glob;
                };
                i = next;
            }
            ch if on_outside(ch) => return true,
            _ => i += 1,
        }
    }
    false
}

/// Whether shell glob `glob` could match all of `text` in `O(glob.len() * text.len())` time.
/// Errs towards `true`: a bracket expression or escape can match any suffix, and `?` advances
/// one or more bytes (conservative for multi-byte UTF-8 characters).
pub(crate) fn glob_may_match(glob: &[u8], text: &[u8]) -> bool {
    let n = text.len();
    let mut cur = vec![false; n + 1];
    let mut next = vec![false; n + 1];
    cur[0] = true;
    for &g in glob {
        match g {
            b'[' | b'\\' => return cur.iter().any(|&ok| ok),
            b'*' => {
                let mut seen = false;
                for i in 0..=n {
                    seen |= cur[i];
                    next[i] = seen;
                }
            }
            b'?' => {
                next[0] = false;
                let mut seen = false;
                for i in 1..=n {
                    seen |= cur[i - 1];
                    next[i] = seen;
                }
            }
            _ => {
                next[0] = false;
                for i in 0..n {
                    next[i + 1] = cur[i]
                        && (g == text[i] || (cfg!(windows) && g.eq_ignore_ascii_case(&text[i])));
                }
            }
        }
        std::mem::swap(&mut cur, &mut next);
        if !cur.iter().any(|&ok| ok) {
            return false;
        }
    }
    cur[n]
}

pub(crate) fn has_unclosed_glob_bracket(g: &str) -> bool {
    scan_outside_brackets(g, true, |_| false)
}

fn parse_bounded_interval(pat: &str, start: usize, close: &[u8]) -> Option<(usize, usize, u32)> {
    let (b, n) = (pat.as_bytes(), pat.len());
    let max_rep = if cfg!(target_env = "gnu") { 32_767 } else { 255 };
    let bound = |idx: &mut usize| -> Option<u32> {
        let st = *idx;
        while *idx < n && b[*idx].is_ascii_digit() {
            *idx += 1;
        }
        pat[st..*idx].parse::<u32>().ok().filter(|&v| v <= max_rep)
    };
    let mut j = start;
    let d1 = bound(&mut j)?;
    let mut hi = d1;
    if b.get(j) == Some(&b',') {
        j += 1;
        if b.get(j).is_some_and(u8::is_ascii_digit) {
            let d2 = bound(&mut j)?;
            if d1 > d2 {
                return None;
            }
            hi = d2;
        }
    }
    (b.get(j..j + close.len()) == Some(close)).then_some((j, j + close.len(), hi))
}

#[cfg(all(unix, not(target_os = "illumos"), not(target_os = "solaris")))]
pub(crate) fn has_large_posix_interval(pat: &str, is_bre: bool, cap: u32) -> bool {
    let (b, n, mut i) = (pat.as_bytes(), pat.len(), 0usize);
    while i < n {
        match b[i] {
            b'[' => {
                let Some(end) = find_bracket_close(pat, i, false) else {
                    return false;
                };
                i = end;
            }
            b'\\' if is_bre && b.get(i + 1) == Some(&b'{') => {
                if let Some((_, next_i, hi)) = parse_bounded_interval(pat, i + 2, br"\}") {
                    if hi > cap {
                        return true;
                    }
                    i = next_i;
                } else {
                    i += 2;
                }
            }
            b'\\' => i = (i + 2).min(n),
            b'{' if !is_bre && b.get(i + 1).is_some_and(u8::is_ascii_digit) => {
                if let Some((_, next_i, hi)) = parse_bounded_interval(pat, i + 1, b"}") {
                    if hi > cap {
                        return true;
                    }
                    i = next_i;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    false
}

/// Fallback PCRE2 `\d` -> `[0-9]` / `\D` -> `[^0-9]` rewriter used only when paired with an older
/// `zrg` binary lacking `ZRG_PCRE2_ASCII_BSD_V01`. Bails (`None` -> delegate) on inline `(?...-a`
/// modifiers so `(?-a)\d` / `(?-aD)\d` never produce wrong answers.
pub(crate) fn rewrite_pcre2_ascii_digits(pat: &str) -> Option<String> {
    if !pat.contains(r"\d") && !pat.contains(r"\D") {
        return Some(pat.to_owned());
    }
    if pat.contains("(?") {
        let pb = pat.as_bytes();
        let has_hash = pat.contains('#');
        let mut k = 0;
        while let Some(rel) = pat[k..].find("(?") {
            let p = k + rel + 2;
            if pb.get(p) != Some(&b'#') {
                let end = pat[p..].find([')', ':']).map_or(pb.len(), |r| p + r);
                let opts = &pat[p..end];
                if (has_hash && opts.contains('x'))
                    || opts.split_once('-').is_some_and(|(_, neg)| neg.contains('a'))
                {
                    return None;
                }
            }
            k = p;
        }
    }
    if pat.contains('#') && pat.contains("(*EXTENDED") {
        return None;
    }
    let (b, n, mut i) = (pat.as_bytes(), pat.len(), 0usize);
    let mut out = String::with_capacity(n + 8);
    while i < n {
        match b[i] {
            b'\\' => {
                let &esc = b.get(i + 1)?;
                match esc {
                    b'Q' => match pat[i + 2..].find(r"\E") {
                        Some(rel) => {
                            let end = i + 2 + rel + 2;
                            out.push_str(&pat[i..end]);
                            i = end;
                        }
                        None => {
                            out.push_str(&pat[i..]);
                            break;
                        }
                    },
                    b'd' => {
                        out.push_str("[0-9]");
                        i += 2;
                    }
                    b'D' => {
                        out.push_str("[^0-9]");
                        i += 2;
                    }
                    b'c' => {
                        let &ctrl = b.get(i + 2)?;
                        if !ctrl.is_ascii() {
                            return None;
                        }
                        out.push_str(&pat[i..i + 3]);
                        i += 3;
                    }
                    _ => {
                        let end = after_char(pat, i + 1)?;
                        out.push_str(&pat[i..end]);
                        i = end;
                    }
                }
            }
            b'(' if b.get(i + 1..i + 3) == Some(b"?#") => {
                let rel = pat[i + 3..].find(')')?;
                let end = i + 3 + rel + 1;
                out.push_str(&pat[i..end]);
                i = end;
            }
            b'[' => {
                out.push('[');
                i += 1;
                if b.get(i) == Some(&b'^') {
                    out.push('^');
                    i += 1;
                }
                let (mut at_start, mut prev_dash, mut closed) = (true, false, false);
                while i < n {
                    if b[i] == b']' && !at_start {
                        out.push(']');
                        i += 1;
                        closed = true;
                        break;
                    }
                    if b[i] == b'['
                        && let Some(&d @ (b':' | b'.' | b'=')) = b.get(i + 1)
                        && let Some(rel) =
                            b.get(i + 2..).and_then(|s| s.windows(2).position(|w| w == [d, b']']))
                    {
                        let end = i + 4 + rel;
                        out.push_str(&pat[i..end]);
                        i = end;
                        (at_start, prev_dash) = (false, false);
                        continue;
                    }
                    if b[i] == b'\\' {
                        let &esc = b.get(i + 1)?;
                        match esc {
                            b'Q' | b'D' | b'c' => return None,
                            b'd' => {
                                if prev_dash
                                    || (b.get(i + 2) == Some(&b'-') && b.get(i + 3) != Some(&b']'))
                                {
                                    return None;
                                }
                                out.push_str("0-9");
                                i += 2;
                                (at_start, prev_dash) = (false, false);
                            }
                            _ => {
                                let end = after_char(pat, i + 1)?;
                                out.push_str(&pat[i..end]);
                                i = end;
                                (at_start, prev_dash) = (false, false);
                            }
                        }
                    } else if b[i] == b'-' {
                        prev_dash = !at_start && !prev_dash && b.get(i + 1) != Some(&b']');
                        out.push('-');
                        i += 1;
                        at_start = false;
                    } else {
                        let end = after_char(pat, i)?;
                        out.push_str(&pat[i..end]);
                        i = end;
                        (at_start, prev_dash) = (false, false);
                    }
                }
                if !closed {
                    return None;
                }
            }
            _ => {
                let end = after_char(pat, i)?;
                out.push_str(&pat[i..end]);
                i = end;
            }
        }
    }
    Some(out)
}

/// Translates a pattern, leaving marks in it that `render` has to replace.
pub(crate) fn posix_to_rust_regex(
    pat: &str,
    is_bre: bool,
    allow_classes: bool,
    allow_ranges: bool,
    icase: bool,
    word_regexp: bool,
    allow_leading_escaped_hyphen: bool,
) -> Option<String> {
    let (b, n, mut out) = (pat.as_bytes(), pat.len(), String::with_capacity(pat.len() + 8));
    let (mut i, mut atom_start, mut quantified) = (0usize, None::<usize>, false);
    let (mut bre_anchor_ok, mut bre_star_ok) = (true, is_bre);
    let (mut total_groups, mut closed_mask, mut groups) =
        (0u16, 0u16, Vec::<(u16, bool, usize, u64)>::new());
    let (mut last_atom_rep, mut rep_budget) = (1u64, 0u64);
    let mark = |atom: &mut Option<usize>,
                quant: &mut bool,
                atom_rep: &mut u64,
                pos: usize,
                stk: &mut [(u16, bool, usize, u64)]| {
        *atom = Some(pos);
        *quant = false;
        *atom_rep = 1;
        if let Some((_, t, _, _)) = stk.last_mut() {
            *t = true;
        }
    };
    let apply_quant =
        |out: &mut String, atom: Option<usize>, quant: &mut bool, q: &str| -> Option<()> {
            let start = atom?;
            if *quant {
                if !cfg!(target_env = "gnu") {
                    return None;
                }
                out.insert_str(start, "(?:");
                out.push(')');
            }
            out.push_str(q);
            *quant = true;
            Some(())
        };

    while i < n {
        let at_bre_start = bre_anchor_ok;
        let at_bre_star_lit = bre_star_ok;
        bre_anchor_ok = false;
        bre_star_ok = false;
        let (esc, ch, step) = if b[i] == b'\\' {
            let (nxt, len) = char_at(pat, i + 1)?;
            (true, nxt, 1 + len)
        } else {
            let (cur, len) = char_at(pat, i)?;
            (false, cur, len)
        };
        match (esc, ch) {
            (false, '[') => {
                let pos = out.len();
                i = copy_bracket_expr(pat, i, &mut out, allow_classes, allow_ranges, icase)?;
                mark(&mut atom_start, &mut quantified, &mut last_atom_rep, pos, &mut groups);
                continue;
            }
            (e, '(') if e == is_bre => {
                total_groups = total_groups.saturating_add(1);
                groups.push((total_groups, false, out.len(), 1));
                (atom_start, quantified, bre_anchor_ok, bre_star_ok) = (None, false, true, is_bre);
                last_atom_rep = 1;
                out.push('(');
            }
            (e, ')') if e == is_bre => {
                if let Some((gid, group_had_atom, open_pos, group_rep)) = groups.pop() {
                    if (1..=9).contains(&gid) {
                        closed_mask |= 1u16 << gid;
                    }
                    out.push(')');
                    if group_had_atom {
                        mark(
                            &mut atom_start,
                            &mut quantified,
                            &mut last_atom_rep,
                            open_pos,
                            &mut groups,
                        );
                        last_atom_rep = group_rep;
                        if let Some((_, _, _, parent_rep)) = groups.last_mut() {
                            *parent_rep = parent_rep.saturating_add(group_rep.saturating_sub(1));
                        }
                    } else {
                        (atom_start, quantified, last_atom_rep) = (None, false, 1);
                    }
                } else if !is_bre && cfg!(target_env = "gnu") {
                    let pos = out.len();
                    mark(&mut atom_start, &mut quantified, &mut last_atom_rep, pos, &mut groups);
                    out.push_str(r"\)");
                } else {
                    return None;
                }
            }
            (e, '|') if e == is_bre => {
                (atom_start, quantified, bre_anchor_ok, bre_star_ok) = (None, false, true, is_bre);
                last_atom_rep = 1;
                out.push('|');
            }
            (false, '*') => {
                if is_bre && at_bre_star_lit {
                    let pos = out.len();
                    mark(&mut atom_start, &mut quantified, &mut last_atom_rep, pos, &mut groups);
                    out.push_str(r"\*");
                } else {
                    apply_quant(&mut out, atom_start, &mut quantified, "*")?;
                }
            }
            (e, '+') if e == is_bre => {
                apply_quant(&mut out, atom_start, &mut quantified, "+")?;
            }
            (e, '?') if e == is_bre => {
                apply_quant(&mut out, atom_start, &mut quantified, "?")?;
            }
            (true, '{') if is_bre => {
                if atom_start.is_none() || !b.get(i + 2).is_some_and(u8::is_ascii_digit) {
                    return None;
                }
                let (body_end, next_i, hi) = parse_bounded_interval(pat, i + 2, br"\}")?;
                let expanded = last_atom_rep.saturating_mul((hi as u64).max(1));
                rep_budget = rep_budget.saturating_add(expanded);
                if expanded > 32_767 || rep_budget > 65_535 {
                    return None;
                }
                if let Some((_, _, _, grep)) = groups.last_mut() {
                    *grep = grep.saturating_add(expanded.saturating_sub(last_atom_rep));
                }
                last_atom_rep = expanded;
                let start = atom_start?;
                if quantified {
                    if !cfg!(target_env = "gnu") {
                        return None;
                    }
                    out.insert_str(start, "(?:");
                    out.push(')');
                }
                out.push('{');
                out.push_str(&pat[i + 2..body_end]);
                out.push('}');
                (quantified, i) = (true, next_i);
                continue;
            }
            (false, '{') if !is_bre => {
                let Some(&nxt) = b.get(i + 1) else {
                    if !cfg!(target_env = "gnu") || atom_start.is_none() || word_regexp {
                        return None;
                    }
                    let pos = out.len();
                    mark(&mut atom_start, &mut quantified, &mut last_atom_rep, pos, &mut groups);
                    out.push_str(r"\{");
                    i += step;
                    continue;
                };
                // GNU's DFA and regex engines disagree on `{[`, so only it knows the answer.
                if matches!(nxt, b',' | b'[') || (atom_start.is_some() && nxt == b'}') {
                    return None;
                }
                if nxt.is_ascii_digit() {
                    let (_, next_i, hi) = parse_bounded_interval(pat, i + 1, b"}")?;
                    let expanded = last_atom_rep.saturating_mul((hi as u64).max(1));
                    rep_budget = rep_budget.saturating_add(expanded);
                    if expanded > 32_767 || rep_budget > 65_535 {
                        return None;
                    }
                    if let Some((_, _, _, grep)) = groups.last_mut() {
                        *grep = grep.saturating_add(expanded.saturating_sub(last_atom_rep));
                    }
                    last_atom_rep = expanded;
                    apply_quant(&mut out, atom_start, &mut quantified, &pat[i..next_i])?;
                    i = next_i;
                    continue;
                }
                if word_regexp {
                    return None;
                }
                let pos = out.len();
                mark(&mut atom_start, &mut quantified, &mut last_atom_rep, pos, &mut groups);
                out.push_str(r"\{");
            }
            (false, '^') if !is_bre || at_bre_start => {
                (atom_start, quantified) = (None, false);
                if is_bre && at_bre_star_lit {
                    bre_star_ok = true;
                }
                out.push('^');
            }
            (false, '$')
                if !is_bre
                    || i + 1 == n
                    || matches!(b.get(i + 1..i + 3), Some(br"\)" | br"\|")) =>
            {
                (atom_start, quantified) = (None, false);
                out.push('$');
            }
            (true, '`') => {
                (atom_start, quantified) = (None, false);
                if is_bre && at_bre_star_lit {
                    bre_star_ok = true;
                }
                out.push('^');
            }
            (true, '\'') => {
                (atom_start, quantified) = (None, false);
                out.push('$');
            }
            (true, '1'..='9') => {
                if !cfg!(all(unix, not(target_os = "illumos"), not(target_os = "solaris"))) {
                    return None;
                }
                let d = (ch as u16) - (b'0' as u16);
                if (closed_mask & (1u16 << d)) == 0 {
                    return None;
                }
                let pos = out.len();
                mark(&mut atom_start, &mut quantified, &mut last_atom_rep, pos, &mut groups);
                out.push_str(ASCII_NEEDS_POSIX);
                out.push_str(BACKREF);
            }
            (true, 's' | 'S' | 'w' | 'W') => {
                if !allow_classes && cfg!(not(unix)) {
                    return None;
                }
                let pos = out.len();
                mark(&mut atom_start, &mut quantified, &mut last_atom_rep, pos, &mut groups);
                out.push_str(match (allow_classes, ch) {
                    (true, 's') => r"[\t\n\x0B\x0C\r ]",
                    (true, 'S') => r"[^\t\n\x0B\x0C\r ]",
                    (true, 'w') => "[0-9A-Za-z_]",
                    (true, _) => "[^0-9A-Za-z_]",
                    (false, 's') => GNU_S,
                    (false, 'S') => GNU_NS,
                    (false, 'w') => GNU_W,
                    (false, _) => GNU_NW,
                });
            }
            (true, 'b' | 'B' | '<' | '>') => {
                if !allow_classes && cfg!(not(unix)) {
                    return None;
                }
                (atom_start, quantified) = (None, false);
                out.push_str(match (allow_classes, ch) {
                    (true, 'b') => r"\b",
                    (true, 'B') => r"\B",
                    (true, '<') => r"\b{start}",
                    (true, _) => r"\b{end}",
                    (false, 'b') => GNU_B,
                    (false, 'B') => GNU_NB,
                    (false, '<') => GNU_LT,
                    (false, _) => GNU_GT,
                });
            }
            (true, _) => {
                let gnu_leading_hyphen =
                    cfg!(target_env = "gnu") && ch == '-' && allow_leading_escaped_hyphen && i == 0;
                let ok = if is_bre {
                    matches!(ch, '^' | '.' | '[' | '$' | '*' | '\\')
                        || (cfg!(target_env = "gnu") && matches!(ch, ']' | '}'))
                        || gnu_leading_hyphen
                } else {
                    matches!(
                        ch,
                        '^' | '.'
                            | '['
                            | ']'
                            | '$'
                            | '('
                            | ')'
                            | '|'
                            | '*'
                            | '+'
                            | '?'
                            | '{'
                            | '}'
                            | '\\'
                    ) || gnu_leading_hyphen
                };
                if !ok {
                    return None;
                }
                let pos = out.len();
                mark(&mut atom_start, &mut quantified, &mut last_atom_rep, pos, &mut groups);
                out.push('\\');
                out.push(ch);
            }
            (false, '.') => {
                let pos = out.len();
                mark(&mut atom_start, &mut quantified, &mut last_atom_rep, pos, &mut groups);
                out.push_str(DOT);
            }
            (false, _) => {
                let pos = out.len();
                mark(&mut atom_start, &mut quantified, &mut last_atom_rep, pos, &mut groups);
                if matches!(ch, '(' | ')' | '{' | '}' | '+' | '?' | '|' | '^' | '$') {
                    out.push('\\');
                }
                out.push(ch);
            }
        }
        i += step;
    }
    groups.is_empty().then_some(out)
}

fn skip_posix_bracket(b: &[u8], start: usize) -> Option<(usize, bool)> {
    let body_start = start + 1;
    let mut j = body_start;
    if b.get(j) == Some(&b'^') {
        j += 1;
    }
    if b.get(j) == Some(&b']') {
        j += 1;
    }
    while j < b.len() {
        if b[j] == b']' {
            let raw = &b[start..=j];
            let is_word_assert = raw == b"[[:<:]]" || raw == b"[[:>:]]";
            return Some((j + 1, is_word_assert));
        }
        if b[j] == b'[' && matches!(b.get(j + 1), Some(b':' | b'.' | b'=')) {
            let kind = b[j + 1];
            let mut k = j + 2;
            while k + 1 < b.len() {
                if b[k] == kind && b[k + 1] == b']' {
                    break;
                }
                k += 1;
            }
            if k + 1 >= b.len() {
                return None;
            }
            j = k + 2;
            continue;
        }
        j += 1;
    }
    None
}

fn parse_brace_min_pcre2(b: &[u8], brace_idx: usize) -> Option<(usize, usize)> {
    let skip_ws = |mut idx: usize| {
        while matches!(b.get(idx), Some(b' ' | b'\t')) {
            idx += 1;
        }
        idx
    };
    let mut j = skip_ws(brace_idx + 1);
    let d_start = j;
    while b.get(j).is_some_and(u8::is_ascii_digit) {
        j += 1;
    }
    let d_end = j;
    j = skip_ws(j);
    let min_rep: usize = if d_end == d_start {
        if b.get(j) != Some(&b',') {
            return None;
        }
        0
    } else {
        std::str::from_utf8(&b[d_start..d_end]).ok()?.parse().ok()?
    };
    if b.get(j) == Some(&b',') {
        j = skip_ws(j + 1);
        while b.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
        j = skip_ws(j);
    }
    if b.get(j) != Some(&b'}') {
        return None;
    }
    j += 1;
    if matches!(b.get(j), Some(b'?' | b'+')) {
        j += 1;
    }
    Some((min_rep, j))
}

fn parse_brace_min_posix(b: &[u8], brace_idx: usize, is_bre: bool) -> Option<(usize, usize)> {
    let mut j = brace_idx + if is_bre { 2 } else { 1 };
    let d_start = j;
    while b.get(j).is_some_and(u8::is_ascii_digit) {
        j += 1;
    }
    let min_rep: usize = if j == d_start {
        if b.get(j) != Some(&b',') {
            return None;
        }
        0
    } else {
        std::str::from_utf8(&b[d_start..j]).ok()?.parse().ok()?
    };
    if b.get(j) == Some(&b',') {
        j += 1;
        while b.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
    }
    if is_bre {
        if b.get(j) != Some(&b'\\') || b.get(j + 1) != Some(&b'}') {
            return None;
        }
        Some((min_rep, j + 2))
    } else {
        if b.get(j) != Some(&b'}') {
            return None;
        }
        Some((min_rep, j + 1))
    }
}

fn skip_pcre2_bracket(b: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 1;
    if b.get(j) == Some(&b'^') {
        j += 1;
    }
    if b.get(j) == Some(&b']') {
        j += 1;
    }
    while j < b.len() {
        if b[j] == b']' {
            return Some(j + 1);
        }
        if b[j] == b'\\' {
            if b.get(j + 1) == Some(&b'Q') {
                j += 2;
                while j + 1 < b.len() && !(b[j] == b'\\' && b[j + 1] == b'E') {
                    j += 1;
                }
                j = if j + 1 < b.len() { j + 2 } else { b.len() };
                continue;
            }
            j += 2;
            continue;
        }
        if b[j] == b'[' && matches!(b.get(j + 1), Some(b':' | b'.' | b'=')) {
            let kind = b[j + 1];
            let mut k = j + 2;
            while k + 1 < b.len() && !(b[k] == kind && b[k + 1] == b']') {
                k += 1;
            }
            if k + 1 >= b.len() {
                return None;
            }
            j = k + 2;
            continue;
        }
        j += 1;
    }
    None
}

fn skip_pcre2_balanced_group(b: &[u8], idx: &mut usize) -> bool {
    let mut depth = 1usize;
    while *idx < b.len() {
        match b[*idx] {
            b'\\' => {
                if b.get(*idx + 1) == Some(&b'Q') {
                    *idx += 2;
                    while *idx + 1 < b.len() && !(b[*idx] == b'\\' && b[*idx + 1] == b'E') {
                        *idx += 1;
                    }
                    *idx = if *idx + 1 < b.len() { *idx + 2 } else { b.len() };
                } else {
                    *idx = (*idx + 2).min(b.len());
                }
            }
            b'[' => {
                let Some(next) = skip_pcre2_bracket(b, *idx) else {
                    return false;
                };
                *idx = next;
            }
            b'(' => {
                depth += 1;
                *idx += 1;
            }
            b')' => {
                *idx += 1;
                depth -= 1;
                if depth == 0 {
                    return true;
                }
            }
            _ => *idx += 1,
        }
    }
    false
}

fn parse_pcre2_min_len(b: &[u8], idx: &mut usize, top_level: bool) -> Option<usize> {
    let mut overall_min = usize::MAX;
    let mut branch_min = 0usize;
    while *idx < b.len() {
        let ch = b[*idx];
        if ch == b'|' {
            overall_min = overall_min.min(branch_min);
            branch_min = 0;
            *idx += 1;
            continue;
        }
        if ch == b')' {
            if top_level {
                return None;
            }
            *idx += 1;
            return Some(overall_min.min(branch_min));
        }

        let mut pre_fixed = 0usize;
        let atom_min: usize = match ch {
            b'^' | b'$' => {
                *idx += 1;
                0
            }
            b'*' | b'+' | b'?' => return None,
            b'[' => {
                *idx = skip_pcre2_bracket(b, *idx)?;
                1
            }
            b'(' => {
                *idx += 1;
                if b.get(*idx) == Some(&b'*') {
                    return None;
                }
                if b.get(*idx) == Some(&b'?') {
                    *idx += 1;
                    match b.get(*idx).copied()? {
                        b'#' => {
                            *idx += 1;
                            while *idx < b.len() && b[*idx] != b')' {
                                *idx += 1;
                            }
                            if b.get(*idx) != Some(&b')') {
                                return None;
                            }
                            *idx += 1;
                            continue;
                        }
                        b'=' | b'!' => {
                            *idx += 1;
                            if !skip_pcre2_balanced_group(b, idx) {
                                return None;
                            }
                            0
                        }
                        b'<' if matches!(b.get(*idx + 1), Some(b'=' | b'!')) => {
                            *idx += 2;
                            if !skip_pcre2_balanced_group(b, idx) {
                                return None;
                            }
                            0
                        }
                        b':' | b'>' => {
                            *idx += 1;
                            parse_pcre2_min_len(b, idx, false)?
                        }
                        b'<' | b'\'' | b'P' => {
                            if b[*idx] == b'P' {
                                *idx += 1;
                                if b.get(*idx) != Some(&b'<') {
                                    return None;
                                }
                            }
                            let close = if b[*idx] == b'\'' { b'\'' } else { b'>' };
                            *idx += 1;
                            let name_start = *idx;
                            while *idx < b.len() && b[*idx] != close {
                                *idx += 1;
                            }
                            if *idx == name_start || b.get(*idx) != Some(&close) {
                                return None;
                            }
                            *idx += 1;
                            parse_pcre2_min_len(b, idx, false)?
                        }
                        _ => {
                            // Inline flags like (?i), (?i:...), (?-i:...). Reject (?x) free-spacing.
                            while *idx < b.len()
                                && matches!(
                                    b[*idx],
                                    b'i' | b'm'
                                        | b's'
                                        | b'U'
                                        | b'J'
                                        | b'n'
                                        | b'a'
                                        | b'D'
                                        | b'-'
                                        | b'^'
                                )
                            {
                                *idx += 1;
                            }
                            match b.get(*idx).copied() {
                                Some(b')') => {
                                    *idx += 1;
                                    0
                                }
                                Some(b':') => {
                                    *idx += 1;
                                    parse_pcre2_min_len(b, idx, false)?
                                }
                                _ => return None,
                            }
                        }
                    }
                } else {
                    parse_pcre2_min_len(b, idx, false)?
                }
            }
            b'\\' => {
                *idx += 1;
                let esc = *b.get(*idx)?;
                match esc {
                    b'K' => {
                        if !top_level {
                            return None;
                        }
                        *idx += 1;
                        if matches!(b.get(*idx), Some(b'*' | b'+' | b'?' | b'{')) {
                            return None;
                        }
                        branch_min = 0;
                        continue;
                    }
                    b'Q' => {
                        *idx += 1;
                        let q_start = *idx;
                        while *idx + 1 < b.len() && !(b[*idx] == b'\\' && b[*idx + 1] == b'E') {
                            *idx += 1;
                        }
                        let lit_bytes = if *idx + 1 < b.len() {
                            let s = &b[q_start..*idx];
                            *idx += 2;
                            s
                        } else {
                            let s = &b[q_start..];
                            *idx = b.len();
                            s
                        };
                        let char_cnt = std::str::from_utf8(lit_bytes)
                            .map_or(lit_bytes.len(), |s| s.chars().count());
                        pre_fixed = char_cnt.saturating_sub(1);
                        usize::from(char_cnt > 0)
                    }
                    b'E' | b'b' | b'B' | b'A' | b'Z' | b'z' | b'G' | b'<' | b'>' | b'`' | b'\'' => {
                        *idx += 1;
                        0
                    }
                    b'1'..=b'9' | b'k' | b'g' => return None,
                    b'p' | b'P' | b'x' | b'o' | b'N' => {
                        *idx += 1;
                        if b.get(*idx) == Some(&b'{') {
                            while *idx < b.len() && b[*idx] != b'}' {
                                *idx += 1;
                            }
                            if b.get(*idx) != Some(&b'}') {
                                return None;
                            }
                            *idx += 1;
                        } else if esc == b'x' {
                            for _ in 0..2 {
                                if b.get(*idx).is_some_and(u8::is_ascii_hexdigit) {
                                    *idx += 1;
                                }
                            }
                        } else if matches!(esc, b'p' | b'P') && *idx < b.len() {
                            *idx += 1;
                        }
                        1
                    }
                    b'c' => {
                        *idx += 1;
                        if *idx >= b.len() {
                            return None;
                        }
                        *idx += 1;
                        1
                    }
                    b'0' => {
                        *idx += 1;
                        for _ in 0..2 {
                            if matches!(b.get(*idx), Some(b'0'..=b'7')) {
                                *idx += 1;
                            }
                        }
                        1
                    }
                    _ => {
                        let tail = std::str::from_utf8(&b[*idx..]).ok()?;
                        *idx += tail.chars().next()?.len_utf8();
                        1
                    }
                }
            }
            _ => {
                let tail = std::str::from_utf8(&b[*idx..]).ok()?;
                *idx += tail.chars().next()?.len_utf8();
                1
            }
        };

        branch_min = branch_min.saturating_add(pre_fixed);
        let q_min = match b.get(*idx).copied() {
            Some(b'*' | b'?') => {
                *idx += 1;
                if matches!(b.get(*idx), Some(b'?' | b'+')) {
                    *idx += 1;
                }
                0
            }
            Some(b'+') => {
                *idx += 1;
                if matches!(b.get(*idx), Some(b'?' | b'+')) {
                    *idx += 1;
                }
                1
            }
            Some(b'{') => {
                if let Some((m, next)) = parse_brace_min_pcre2(b, *idx) {
                    *idx = next;
                    m
                } else {
                    1
                }
            }
            _ => 1,
        };
        branch_min = branch_min.saturating_add(atom_min.saturating_mul(q_min));
    }

    if !top_level {
        return None;
    }
    Some(overall_min.min(branch_min))
}

fn parse_posix_min_len(b: &[u8], idx: &mut usize, is_bre: bool, top_level: bool) -> Option<usize> {
    let mut overall_min = usize::MAX;
    let mut branch_min = 0usize;
    let mut at_branch_start = true;
    while *idx < b.len() {
        if !is_bre && b[*idx] == b'|' {
            overall_min = overall_min.min(branch_min);
            branch_min = 0;
            at_branch_start = true;
            *idx += 1;
            continue;
        }
        if is_bre && b[*idx] == b'\\' && b.get(*idx + 1) == Some(&b'|') {
            overall_min = overall_min.min(branch_min);
            branch_min = 0;
            at_branch_start = true;
            *idx += 2;
            continue;
        }
        if !is_bre && b[*idx] == b')' {
            if top_level {
                return None;
            }
            *idx += 1;
            return Some(overall_min.min(branch_min));
        }
        if is_bre && b[*idx] == b'\\' && b.get(*idx + 1) == Some(&b')') {
            if top_level {
                return None;
            }
            *idx += 2;
            return Some(overall_min.min(branch_min));
        }

        let atom_min: usize = if b[*idx] == b'^' || b[*idx] == b'$' {
            *idx += 1;
            0
        } else if b[*idx] == b'[' {
            let (next, is_word_assert) = skip_posix_bracket(b, *idx)?;
            *idx = next;
            usize::from(!is_word_assert)
        } else if !is_bre && b[*idx] == b'(' {
            *idx += 1;
            parse_posix_min_len(b, idx, false, false)?
        } else if is_bre && b[*idx] == b'\\' && b.get(*idx + 1) == Some(&b'(') {
            *idx += 2;
            parse_posix_min_len(b, idx, true, false)?
        } else if b[*idx] == b'\\' {
            *idx += 1;
            let esc = *b.get(*idx)?;
            match esc {
                b'1'..=b'9' => return None,
                b'b' | b'B' | b'<' | b'>' | b'`' | b'\'' => {
                    *idx += 1;
                    0
                }
                _ => {
                    let tail = std::str::from_utf8(&b[*idx..]).ok()?;
                    *idx += tail.chars().next()?.len_utf8();
                    1
                }
            }
        } else if (!is_bre && matches!(b[*idx], b'*' | b'+' | b'?'))
            || (is_bre && b[*idx] == b'*' && !at_branch_start)
        {
            return None;
        } else {
            let tail = std::str::from_utf8(&b[*idx..]).ok()?;
            *idx += tail.chars().next()?.len_utf8();
            1
        };
        at_branch_start = false;

        let q_min = if b.get(*idx) == Some(&b'*') {
            while b.get(*idx) == Some(&b'*') {
                *idx += 1;
            }
            0
        } else if !is_bre && matches!(b.get(*idx), Some(b'?' | b'+')) {
            let q = if b[*idx] == b'?' { 0 } else { 1 };
            *idx += 1;
            q
        } else if is_bre
            && b.get(*idx) == Some(&b'\\')
            && matches!(b.get(*idx + 1), Some(b'?' | b'+'))
        {
            let q = if b[*idx + 1] == b'?' { 0 } else { 1 };
            *idx += 2;
            q
        } else if (!is_bre && b.get(*idx) == Some(&b'{'))
            || (is_bre && b.get(*idx) == Some(&b'\\') && b.get(*idx + 1) == Some(&b'{'))
        {
            let (m, next) = parse_brace_min_posix(b, *idx, is_bre)?;
            *idx = next;
            m
        } else {
            1
        };
        branch_min = branch_min.saturating_add(atom_min.saturating_mul(q_min));
    }

    if !top_level {
        return None;
    }
    Some(overall_min.min(branch_min))
}

/// Conservative check for POSIX BRE/ERE patterns: returns `false` only when every match
/// provably consumes at least 1 byte.
pub(crate) fn posix_pattern_may_match_empty(pat: &str, is_bre: bool) -> bool {
    if pat.is_empty() {
        return true;
    }
    let mut idx = 0usize;
    !matches!(parse_posix_min_len(pat.as_bytes(), &mut idx, is_bre, true), Some(n) if n >= 1)
}

/// Conservative check for PCRE2 (`-P`) patterns: returns `false` only when every match
/// provably consumes at least 1 byte after any `\K` match-start reset or lookaround.
pub(crate) fn pcre2_pattern_may_match_empty(pat: &str) -> bool {
    if pat.is_empty()
        || pat.contains("(*")
        || pat.contains("(?|")
        || pat.contains("(?R")
        || pat.contains("(?0")
        || pat.contains("(?&")
        || pat.contains("(?P>")
    {
        return true;
    }
    let mut idx = 0usize;
    !matches!(parse_pcre2_min_len(pat.as_bytes(), &mut idx, true), Some(n) if n >= 1)
}

fn fold_ascii_bracket_body(body: &str) -> Option<String> {
    let b = body.as_bytes();
    let mut bits: u128 = 0;
    let mut i = 0;
    let next_atom = |idx: usize| -> Option<(u8, usize, bool)> {
        if idx >= b.len() {
            return None;
        }
        if b[idx] == b'\\' {
            Some((*b.get(idx + 1)?, idx + 2, true))
        } else {
            Some((b[idx], idx + 1, false))
        }
    };
    while let Some((c, next_i, _escaped)) = next_atom(i) {
        if b.get(next_i) == Some(&b'-') {
            let (end_c, after_end, _) = next_atom(next_i + 1)?;
            for ch in c..=end_c {
                bits |= 1u128 << ch;
            }
            i = after_end;
        } else {
            bits |= 1u128 << c;
            i = next_i;
        }
    }
    let lower = (bits >> b'a') & ((1u128 << 26) - 1);
    let upper = (bits >> b'A') & ((1u128 << 26) - 1);
    let alpha = lower | upper;
    bits |= (alpha << b'a') | (alpha << b'A');
    let mut out = String::with_capacity(32);
    let push_byte = |dst: &mut String, byte: u8| match byte {
        b'\\' | b'[' | b']' | b'-' | b'^' | b'&' | b'~' => {
            dst.push('\\');
            dst.push(char::from(byte));
        }
        0x20..=0x7E => dst.push(char::from(byte)),
        _ => {
            use std::fmt::Write;
            let _ = write!(dst, "\\x{byte:02X}");
        }
    };
    let mut byte = 0u8;
    while byte < 128 {
        if (bits >> byte) & 1 != 0 {
            let start = byte;
            while byte + 1 < 128 && (bits >> (byte + 1)) & 1 != 0 {
                byte += 1;
            }
            push_byte(&mut out, start);
            if byte > start {
                if byte > start + 1 {
                    out.push('-');
                }
                push_byte(&mut out, byte);
            }
        }
        byte += 1;
    }
    if (bits >> b'i') & 1 != 0 {
        out.push_str(r"\u{0131}");
    }
    if (bits >> b's') & 1 != 0 {
        out.push_str(r"\u{017F}");
    }
    Some(out)
}

fn take_translated_bracket(s: &str) -> Option<(&str, &str)> {
    let b = s.as_bytes();
    if b.first() != Some(&b'[') {
        return None;
    }
    let mut i = 1 + usize::from(b.get(1) == Some(&b'^'));
    while i < b.len() {
        if b[i] == b'\\' {
            i = after_char(s, i + 1)?;
        } else if b[i] == b']' {
            return Some(s.split_at(i + 1));
        } else {
            i += 1;
        }
    }
    None
}

#[cfg(any(all(unix, not(target_os = "illumos"), not(target_os = "solaris")), test))]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn ere_escape_fixed(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if matches!(
            c,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// GNU `grep -E` sets `RE_CONTEXT_INVALID_DUP` so a trailing unescaped `{` after an atom is a
/// literal `{`, whereas glibc `regcomp(..., REG_EXTENDED)` rejects trailing `{` unless escaped.
#[cfg(any(all(unix, not(target_os = "illumos"), not(target_os = "solaris")), test))]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn normalize_gnu_ere_trailing_brace(pat: &str) -> String {
    if !pat.ends_with('{') {
        return pat.to_owned();
    }
    let prefix = &pat[..pat.len() - 1];
    let trailing_bs = prefix.bytes().rev().take_while(|&b| b == b'\\').count();
    if trailing_bs % 2 == 1 {
        return pat.to_owned();
    }
    format!("{prefix}\\{{")
}

#[cfg(all(unix, not(target_env = "gnu"), not(target_os = "illumos"), not(target_os = "solaris")))]
pub(crate) fn uses_native_posix_bre(pat: &str, is_ere: bool) -> bool {
    !is_ere
        && (1..=9).any(|d| pat.contains(&format!("\\{d}")))
        && ![r"\|", r"\+", r"\?", r"\s", r"\S", r"\w", r"\W", r"\`", r"\'"]
            .iter()
            .any(|ext| pat.contains(ext))
}

#[cfg(all(unix, not(target_env = "gnu"), not(target_os = "illumos"), not(target_os = "solaris")))]
pub(crate) fn portable_ere_for_regcomp(pat: &str, is_ere: bool) -> String {
    let mut out = String::with_capacity(pat.len() + 16);
    let b = pat.as_bytes();
    let mut i = 0;
    let mut in_bracket = false;
    while i < b.len() {
        if in_bracket {
            if b[i] == b'['
                && let Some(&d @ (b':' | b'.' | b'=')) = b.get(i + 1)
                && let Some(rel) =
                    b.get(i + 2..).and_then(|s| s.windows(2).position(|w| w == [d, b']']))
            {
                let end = i + 4 + rel;
                out.push_str(&pat[i..end]);
                i = end;
                continue;
            }
            if b[i] == b']' {
                in_bracket = false;
            }
            let ch = pat[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b[i] == b'[' {
            in_bracket = true;
            out.push('[');
            i += 1;
            if b.get(i) == Some(&b'^') {
                out.push('^');
                i += 1;
            }
            if b.get(i) == Some(&b']') {
                out.push(']');
                i += 1;
            }
            continue;
        }
        if b[i] == b'\\' && i + 1 < b.len() {
            let nxt = pat[i + 1..].chars().next().unwrap();
            match nxt {
                's' => out.push_str("[[:space:]]"),
                'S' => out.push_str("[^[:space:]]"),
                'w' => out.push_str("[[:alnum:]_]"),
                'W' => out.push_str("[^[:alnum:]_]"),
                '`' => out.push('^'),
                '\'' => out.push('$'),
                '(' | ')' | '|' | '+' | '?' | '{' | '}' if !is_ere => out.push(nxt),
                _ => {
                    out.push('\\');
                    out.push(nxt);
                }
            }
            i += 1 + nxt.len_utf8();
            continue;
        }
        let ch = pat[i..].chars().next().unwrap();
        if !is_ere && matches!(ch, '(' | ')' | '|' | '+' | '?' | '{' | '}') {
            out.push('\\');
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub(crate) fn fold_gnu_utf8_icase(s: &str, is_fixed: bool) -> Option<String> {
    let mut out = String::with_capacity(s.len() + 16);
    let mut rest = s;
    while !rest.is_empty() {
        if !is_fixed && let Some(after_nul) = rest.strip_prefix('\0') {
            let mut chars = after_nul.chars();
            let tag = chars.next()?;
            let tail = chars.as_str();
            match tag {
                'l' => {
                    let (brk, after_end) = tail.split_once(LOCALE_END)?;
                    if brk.contains(['\u{0130}', '\u{0131}', '\u{017F}', '\u{212A}']) {
                        out.push_str(ASCII_NEEDS_POSIX);
                    }
                    out.extend([LOCALE, brk, LOCALE_END]);
                    rest = after_end;
                }
                'c' => {
                    let (brk, after_end) = tail.split_once(CROSS_LOCALE_END)?;
                    out.extend([ASCII_NEEDS_POSIX, CROSS_LOCALE, brk, CROSS_LOCALE_END]);
                    rest = after_end;
                }
                'n' => {
                    let (brk, after_end) = tail.split_once(NEGATED_END)?;
                    if brk.is_ascii() {
                        let folded = fold_ascii_bracket_body(&brk[2..brk.len() - 1])?;
                        out.extend([NEGATED, "(?-i:[^", &folded, "])", NEGATED_END, WIDE]);
                    } else if cfg!(unix) {
                        if brk.contains(['\u{0130}', '\u{0131}', '\u{017F}', '\u{212A}']) {
                            out.push_str(ASCII_NEEDS_POSIX);
                        }
                        out.extend([LOCALE, brk, LOCALE_END]);
                    } else {
                        return None;
                    }
                    rest = after_end;
                }
                'r' => {
                    let (brk, after_end) = tail.split_once(RANGE_END)?;
                    if brk.is_ascii() {
                        let folded = fold_ascii_bracket_body(&brk[1..brk.len() - 1])?;
                        out.extend([RANGE, "(?-i:[", &folded, "])", RANGE_END, WIDE]);
                    } else if cfg!(unix) {
                        if brk.contains(['\u{0130}', '\u{0131}', '\u{017F}', '\u{212A}']) {
                            out.push_str(ASCII_NEEDS_POSIX);
                        }
                        out.extend([LOCALE, brk, LOCALE_END]);
                    } else {
                        return None;
                    }
                    rest = after_end;
                }
                _ => {
                    out.push('\0');
                    out.push(tag);
                    rest = tail;
                }
            }
            continue;
        }
        if !is_fixed && rest.starts_with('[') {
            let (brk, after) = take_translated_bracket(rest)?;
            if brk.is_ascii() {
                let negated = brk.starts_with("[^");
                let inner = &brk[1 + usize::from(negated)..brk.len() - 1];
                let folded = fold_ascii_bracket_body(inner)?;
                out.extend(["(?-i:[", if negated { "^" } else { "" }, &folded, "])", WIDE]);
            } else if cfg!(unix) {
                if brk.contains(['\u{0130}', '\u{0131}', '\u{017F}', '\u{212A}']) {
                    out.push_str(ASCII_NEEDS_POSIX);
                }
                out.extend([LOCALE, brk, LOCALE_END]);
            } else {
                return None;
            }
            rest = after;
            continue;
        }
        let mut chars = rest.chars();
        let c = chars.next()?;
        rest = chars.as_str();
        match c {
            '\\' if !is_fixed => {
                let mut esc = rest.chars();
                let nxt = esc.next()?;
                rest = esc.as_str();
                out.push('\\');
                if !nxt.is_ascii() {
                    if cfg!(not(unix)) {
                        return None;
                    }
                    out.pop();
                    if matches!(nxt, '\u{0130}' | '\u{0131}' | '\u{017F}' | '\u{212A}') {
                        out.push_str(ASCII_NEEDS_POSIX);
                    }
                    let mut buf = [0u8; 4];
                    out.extend([ICASE_NON_ASCII, nxt.encode_utf8(&mut buf), ICASE_NON_ASCII_END]);
                } else {
                    out.push(nxt);
                }
            }
            'i' | 'I' => out.push_str(r"(?-i:[iI\u{0131}])"),
            'k' | 'K' => out.push_str("(?-i:[kK])"),
            _ if !c.is_ascii() => {
                if cfg!(not(unix)) {
                    return None;
                }
                if matches!(c, '\u{0130}' | '\u{0131}' | '\u{017F}' | '\u{212A}') {
                    out.push_str(ASCII_NEEDS_POSIX);
                }
                let mut buf = [0u8; 4];
                out.extend([ICASE_NON_ASCII, c.encode_utf8(&mut buf), ICASE_NON_ASCII_END]);
            }
            _ => {
                if is_fixed
                    && matches!(
                        c,
                        '\\' | '.'
                            | '+'
                            | '*'
                            | '?'
                            | '('
                            | ')'
                            | '|'
                            | '['
                            | ']'
                            | '{'
                            | '}'
                            | '^'
                            | '$'
                    )
                {
                    out.push('\\');
                }
                out.push(c);
            }
        }
    }
    Some(out)
}

pub(crate) fn diagnose_posix_failure(pat: &str, is_bre: bool) -> &'static str {
    if pat.contains("[.") || pat.contains("[=") {
        return if is_bre { "bre_complex:collating_elem" } else { "ere_complex:collating_elem" };
    }
    if (1..=9).any(|d| pat.contains(&format!("\\{d}"))) {
        return if is_bre { "bre_complex:backref" } else { "ere_complex:backref" };
    }
    if !is_bre && (pat.contains("{[") || pat.contains("{,") || pat.contains("{}")) {
        return "ere_complex:ambiguous_brace";
    }
    if !is_bre && pat.starts_with(['*', '+', '?']) {
        return "ere_complex:leading_quantifier";
    }
    if pat.contains('\\') {
        return if is_bre { "bre_complex:escape_or_syntax" } else { "ere_complex:stray_or_syntax" };
    }
    if is_bre { "bre_complex:invalid_syntax" } else { "ere_complex:invalid_syntax" }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bre_to_rust_regex(pat: &str) -> Option<String> {
        posix_to_rust_regex(pat, true, true, true, false, false, true)
    }
    fn ere_to_rust_regex(pat: &str) -> Option<String> {
        posix_to_rust_regex(pat, false, true, true, false, false, true)
    }

    #[test]
    fn bre_ere_and_pcre2_digit_translation() {
        assert_eq!(bre_to_rust_regex("fn foo(x: i32)").as_deref(), Some(r"fn foo\(x: i32\)"));
        assert_eq!(bre_to_rust_regex(r"\1"), None);
        assert_eq!(bre_to_rust_regex(r"\(a\1\)"), None);
        #[cfg(all(unix, not(target_os = "illumos"), not(target_os = "solaris")))]
        {
            assert_eq!(
                bre_to_rust_regex(r"\(ab\)\1").map(|m| render(&m, Rendering::Dfa)).as_deref(),
                Some("(ab)(?:(?-u:.)*)")
            );
            assert_eq!(
                ere_to_rust_regex(r"(ab)\1").map(|m| render(&m, Rendering::Dfa)).as_deref(),
                Some("(ab)(?:(?-u:.)*)")
            );
        }
        assert_eq!(bre_to_rust_regex("*foo").as_deref(), Some(r"\*foo"));
        assert_eq!(bre_to_rust_regex("^*foo").as_deref(), Some(r"^\*foo"));
        assert_eq!(bre_to_rust_regex(r"\(*foo\)").as_deref(), Some(r"(\*foo)"));
        assert_eq!(bre_to_rust_regex(r"a\|*foo").as_deref(), Some(r"a|\*foo"));
        assert_eq!(bre_to_rust_regex("**foo").as_deref(), Some(r"\**foo"));
        assert_eq!(ere_to_rust_regex("(^|$)").as_deref(), Some("(^|$)"));
        assert_eq!(ere_to_rust_regex("()foo").as_deref(), Some("()foo"));
        assert_eq!(bre_to_rust_regex(r"\(\)foo").as_deref(), Some("()foo"));
        assert_eq!(ere_to_rust_regex("()*foo"), None);
        assert_eq!(bre_to_rust_regex(r"\d+"), None);
        assert_eq!(bre_to_rust_regex("a^b$c").as_deref(), Some(r"a\^b\$c"));
        assert_eq!(bre_to_rust_regex("^head$").as_deref(), Some("^head$"));
        assert_eq!(bre_to_rust_regex(r"a\{2\}").as_deref(), Some("a{2}"));
        assert_eq!(bre_to_rust_regex(r"a\{2,\}").as_deref(), Some("a{2,}"));
        assert_eq!(bre_to_rust_regex(r"a\{2,5\}").as_deref(), Some("a{2,5}"));
        assert_eq!(bre_to_rust_regex(r"\(ab\)\{0,3\}").as_deref(), Some("(ab){0,3}"));
        for bad_bre_iv in [
            r"\{2\}",
            r"a\{3,2\}",
            r"a\{32768\}",
            r"\(a\{0,500\}\)\{0,500\}",
            r"a\{,2\}",
            r"a\{\}",
            r"a\{2",
        ] {
            assert_eq!(bre_to_rust_regex(bad_bre_iv), None, "{bad_bre_iv}");
        }
        #[cfg(not(target_env = "gnu"))]
        assert_eq!(bre_to_rust_regex(r"a\{256\}"), None);
        #[cfg(target_env = "gnu")]
        {
            assert_eq!(bre_to_rust_regex(r"a\{256\}").as_deref(), Some("a{256}"));
            assert_eq!(bre_to_rust_regex(r"a\{1500\}").as_deref(), Some("a{1500}"));
            assert_eq!(bre_to_rust_regex(r"a\{0,32767\}").as_deref(), Some("a{0,32767}"));
            assert_eq!(ere_to_rust_regex("a+?b").as_deref(), Some("(?:a+)?b"));
            assert_eq!(ere_to_rust_regex("(ab)*?c").as_deref(), Some("(?:(ab)*)?c"));
            assert_eq!(ere_to_rust_regex("foo {").as_deref(), Some(r"foo \{"));
            assert_eq!(ere_to_rust_regex("a)b").as_deref(), Some(r"a\)b"));
            assert_eq!(bre_to_rust_regex(r"\[foo\]").as_deref(), Some(r"\[foo\]"));
            assert_eq!(bre_to_rust_regex(r"foo\}").as_deref(), Some(r"foo\}"));
            assert_eq!(bre_to_rust_regex(r"\-foo").as_deref(), Some(r"\-foo"));
            assert_eq!(ere_to_rust_regex(r"\-foo").as_deref(), Some(r"\-foo"));
            assert_eq!(bre_to_rust_regex(r"a\-b"), None);
            assert_eq!(ere_to_rust_regex(r"a\-b"), None);
            assert_eq!(posix_to_rust_regex(r"\-foo", true, true, true, false, false, false), None);
            assert_eq!(posix_to_rust_regex(r"\-foo", false, true, true, false, false, false), None);
        }
        assert_eq!(ere_to_rust_regex("[&&]").as_deref(), Some(r"[\&\&]"));
        assert_eq!(ere_to_rust_regex("[--9]").as_deref(), Some(r"[\--9]"));
        assert_eq!(ere_to_rust_regex("[---]").as_deref(), Some(r"[\--\-]"));
        assert_eq!(bre_to_rust_regex("[[:alpha:]]").as_deref(), Some("[[:alpha:]]"));
        for bad in ["[[:bogus:]]", "[[:ALPHA:]]", "[[:word:]]", "[[:ascii:]]"] {
            assert_eq!(bre_to_rust_regex(bad), None);
        }
        assert_eq!(
            ere_to_rust_regex(r#"{"status": [0-9]{3}}"#).as_deref(),
            Some(r#"\{"status": [0-9]{3}\}"#)
        );
        assert_eq!(ere_to_rust_regex(r"\t"), None);
        assert_eq!(rewrite_pcre2_ascii_digits(r"\d+").as_deref(), Some("[0-9]+"));
        assert_eq!(rewrite_pcre2_ascii_digits(r"\D+").as_deref(), Some("[^0-9]+"));
        assert_eq!(rewrite_pcre2_ascii_digits(r"\\d\\\d").as_deref(), Some(r"\\d\\[0-9]"));
        assert_eq!(rewrite_pcre2_ascii_digits(r"(*UCP)\d").as_deref(), Some("(*UCP)[0-9]"));
        assert_eq!(rewrite_pcre2_ascii_digits(r"(?a-i)\d").as_deref(), Some("(?a-i)[0-9]"));
        assert_eq!(rewrite_pcre2_ascii_digits(r"[\d_a-f]").as_deref(), Some("[0-9_a-f]"));
        assert_eq!(rewrite_pcre2_ascii_digits(r"[^\d]").as_deref(), Some("[^0-9]"));
        assert_eq!(rewrite_pcre2_ascii_digits(r"\Q\d\E\d").as_deref(), Some(r"\Q\d\E[0-9]"));
        assert_eq!(rewrite_pcre2_ascii_digits(r"\Q\\E\d").as_deref(), Some(r"\Q\\E[0-9]"));
        assert_eq!(rewrite_pcre2_ascii_digits(r"(?#\d)\d").as_deref(), Some(r"(?#\d)[0-9]"));
        for pcre2_del in [
            r"[\D]",
            r"[^\D]",
            r"[a-\d]",
            r"[\d-z]",
            r"[\Q\d\E]",
            r"(?-a)\d",
            r"(?-aD)\d",
            r"(?i-a)\d",
            r"(?-ia)\d",
            r"(?-a:\d)",
        ] {
            assert_eq!(rewrite_pcre2_ascii_digits(pcre2_del), None, "{pcre2_del}");
        }
        assert!(!has_unclosed_glob_bracket("*.[ch]"));
        assert!(has_unclosed_glob_bracket("[") && has_unclosed_glob_bracket("foo[bar"));
        assert_eq!(
            posix_to_rust_regex(r"\(^a\)", true, true, true, false, false, false).as_deref(),
            Some("(^a)")
        );
        assert_eq!(
            posix_to_rust_regex(r"\(a\|^b\)", true, true, true, false, false, false).as_deref(),
            Some("(a|^b)")
        );
        assert_eq!(
            posix_to_rust_regex(r"\\(^a", true, true, true, false, false, false).as_deref(),
            Some(r"\\\(\^a")
        );
        assert_eq!(posix_to_rust_regex("{x", false, true, true, false, true, false), None);
        assert_eq!(bre_to_rust_regex(r"\`foo\'").as_deref(), Some("^foo$"));
        assert_eq!(ere_to_rust_regex(r"\bfoo\b").as_deref(), Some(r"\bfoo\b"));
        assert_eq!(bre_to_rust_regex(r"\<foo\>").as_deref(), Some(r"\b{start}foo\b{end}"));
        assert_eq!(
            ere_to_rust_regex(r"\w+\s+\S+\W+").as_deref(),
            Some(r"[0-9A-Za-z_]+[\t\n\x0B\x0C\r ]+[^\t\n\x0B\x0C\r ]+[^0-9A-Za-z_]+")
        );
        assert_eq!(
            posix_to_rust_regex(
                "[[:digit:]][[:xdigit:]]",
                false,
                false,
                false,
                false,
                false,
                false
            )
            .map(|m| render(&m, Rendering::Dfa))
            .as_deref(),
            Some("[0-9][0-9A-Fa-f]")
        );
        #[cfg(all(unix, not(target_os = "illumos"), not(target_os = "solaris")))]
        {
            let cross =
                posix_to_rust_regex("[!-~]", false, false, false, false, false, false).unwrap();
            assert!(cross.contains(ASCII_NEEDS_POSIX) && cross.contains(CROSS_LOCALE));
            assert_eq!(render(&cross, Rendering::Dfa), "(?:(?-u:.)+)");
        }
        #[cfg(any(not(unix), target_os = "illumos", target_os = "solaris"))]
        {
            assert_eq!(
                posix_to_rust_regex("[!-~]", false, false, false, false, false, false),
                None
            );
            assert_eq!(
                posix_to_rust_regex("[A-z]", false, false, false, false, false, false),
                None
            );
        }
        assert_eq!(posix_to_rust_regex("[z-a]", false, false, false, false, false, false), None);
        assert_eq!(posix_to_rust_regex(r"\b+", false, true, true, false, false, false), None);
    }

    #[test]
    fn glob_may_match_polynomial_on_pathological_wildcards() {
        let a40 = vec![b'a'; 40];
        let stars = b"*a*a*a*a*a*a*a*a*a*aX";
        let qmarks = b"??????????X";
        let t0 = std::time::Instant::now();
        assert!(!glob_may_match(stars, &a40));
        assert!(!glob_may_match(qmarks, &a40));
        assert!(t0.elapsed() < std::time::Duration::from_millis(50));
        assert!(glob_may_match(b"*a*a*", &a40));
        assert!(glob_may_match(b"src", b"src"));
        assert!(glob_may_match(b"s?c", b"src"));
        assert!(glob_may_match(b"s[a-z]c", b"src"));
        assert!(!glob_may_match(b"foo", b"bar"));
    }

    #[test]
    fn non_nullable_pcre2_and_posix_analyzers() {
        for non_empty_pcre in [
            r"(?<=id = )\d+",
            r"(?<!foo)\w+",
            r"id = \K\d+",
            r"foo\K\d+|bar\K[a-z]+",
            r"(?:foo|bar)",
            r"https?://[^ ]+",
            r"\bword\b",
            r"\Qfoo*\E",
            r"\Qabc\E?",
            r"a{0,3}b",
            r"(?i:hello)+",
            r"(?<id>[0-9]+)",
        ] {
            assert!(!pcre2_pattern_may_match_empty(non_empty_pcre), "{non_empty_pcre}");
        }
        for nullable_pcre in [
            "",
            r"id = \K\d*",
            r"foo\K",
            r"(?=foo)",
            r"(?<=foo)",
            r"(?:foo|)",
            r"a?",
            r"\Qa\E?",
            r"\Q\E",
            r"\E",
            r"\b",
            r"(?x) a ",
            r"(foo)\1*",
            r"(*ACCEPT)a",
            "a{,3}",
            "a{ 0 , 3 }",
        ] {
            assert!(pcre2_pattern_may_match_empty(nullable_pcre), "{nullable_pcre}");
        }

        for (pat, is_bre) in [
            (r"foo\|bar", true),
            ("foo|bar", true),
            (r"colou\?r", true),
            (r"a.\{0,3\}", true),
            (r"\<word\>", true),
            ("colou?r", false),
            ("(foo|bar)+", false),
            ("a.{0,3}", false),
            ("[[:alpha:]]+", false),
        ] {
            assert!(!posix_pattern_may_match_empty(pat, is_bre), "{pat} (bre={is_bre})");
        }
        for (pat, is_bre) in [
            ("", true),
            (r"foo\|", true),
            (r"a\{0,3\}", true),
            (r"\(foo\)\?", true),
            ("[[:<:]]", true),
            ("a?", false),
            ("a{,3}", false),
            ("(foo|)", false),
            (r"\b", false),
        ] {
            assert!(posix_pattern_may_match_empty(pat, is_bre), "{pat} (bre={is_bre})");
        }
    }

    #[test]
    fn strip_non_ascii_bracket_does_not_negate_caret() {
        assert_eq!(super::strip_non_ascii_from_bracket("[é^a]"), r"[\^a]");
        assert_eq!(super::strip_non_ascii_from_bracket("[^éa]"), "[^a]");
        let col_caret =
            super::posix_to_rust_regex("[[.^.]a]", false, true, true, false, false, false)
                .expect("collating caret");
        let rendered = super::render(&col_caret, super::Rendering::Dfa);
        assert!(!rendered.contains("[^a]"), "unexpected negation: {rendered}");
    }
}
