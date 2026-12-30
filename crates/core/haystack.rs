/*!
Defines a builder for haystacks.

A "haystack" represents something we want to search. It encapsulates the logic
for whether a haystack ought to be searched or not, separate from the standard
ignore rules and other filtering logic.

Effectively, a haystack wraps a directory entry and adds some light application
level logic around it.
*/

use std::{path::Path, sync::OnceLock};

struct GnuGlobPat {
    raw: String,
    chars: Vec<char>,
    needs_char_mode: bool,
}

struct GnuFileGlobs {
    default_include: bool,
    rules: Vec<(bool, Option<GnuGlobPat>)>,
}

fn char_in_posix_class(cls: &str, ch: char) -> bool {
    match cls {
        "alnum" => ch.is_alphanumeric(),
        "alpha" => ch.is_alphabetic(),
        "ascii" => ch.is_ascii(),
        "blank" => matches!(ch, ' ' | '\t'),
        "cntrl" => ch.is_control(),
        "digit" => ch.is_ascii_digit(),
        "graph" => !ch.is_whitespace() && !ch.is_control(),
        "lower" => ch.is_lowercase(),
        "print" => ch == ' ' || (!ch.is_whitespace() && !ch.is_control()),
        "punct" => ch.is_ascii_punctuation(),
        "space" => ch.is_whitespace(),
        "upper" => ch.is_uppercase(),
        "xdigit" => ch.is_ascii_hexdigit(),
        _ => false,
    }
}

fn match_glob_bracket_char(
    pat: &[char],
    start: usize,
    ch: char,
) -> Option<(bool, usize)> {
    let n = pat.len();
    let mut i = start + 1;
    let negated = i < n && matches!(pat[i], '!' | '^');
    if negated {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < n {
        if pat[i] == ']' && !first {
            return Some((if negated { !matched } else { matched }, i + 1));
        }
        first = false;
        if pat[i] == '['
            && pat.get(i + 1) == Some(&':')
            && let Some(rel) =
                pat[i + 2..].windows(2).position(|w| w == [':', ']'])
        {
            let cls: String = pat[i + 2..i + 2 + rel].iter().collect();
            if char_in_posix_class(&cls, ch) {
                matched = true;
            }
            i += 4 + rel;
            continue;
        }
        let lo = if pat[i] == '\\' {
            i += 1;
            *pat.get(i)?
        } else {
            pat[i]
        };
        if pat.get(i + 1) == Some(&'-')
            && pat.get(i + 2).is_some_and(|&c| c != ']')
        {
            i += 2;
            let hi = if pat[i] == '\\' {
                i += 1;
                *pat.get(i)?
            } else {
                pat[i]
            };
            if lo <= ch && ch <= hi {
                matched = true;
            }
        } else if ch == lo {
            matched = true;
        }
        i += 1;
    }
    None
}

fn posix_glob_chars(pat: &[char], text: &[char]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);
    while ti < text.len() {
        if pi < pat.len() {
            match pat[pi] {
                '*' => {
                    star_pi = Some(pi);
                    pi += 1;
                    star_ti = ti;
                    continue;
                }
                '?' => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                '[' => {
                    if let Some((ok, next_pi)) =
                        match_glob_bracket_char(pat, pi, text[ti])
                    {
                        if ok {
                            pi = next_pi;
                            ti += 1;
                            continue;
                        }
                    } else if text[ti] == '[' {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
                '\\' if pi + 1 < pat.len() => {
                    if pat[pi + 1] == text[ti] {
                        pi += 2;
                        ti += 1;
                        continue;
                    }
                }
                c if c == text[ti] => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

fn posix_glob_bytes(pat: &[u8], text: &[u8]) -> bool {
    let pat_chars: Vec<char> = pat.iter().map(|&b| char::from(b)).collect();
    let text_chars: Vec<char> = text.iter().map(|&b| char::from(b)).collect();
    posix_glob_chars(&pat_chars, &text_chars)
}

fn gnu_file_globs() -> Option<&'static GnuFileGlobs> {
    static GLOBS: OnceLock<Option<GnuFileGlobs>> = OnceLock::new();
    GLOBS
        .get_or_init(|| {
            let raw = std::env::var_os("ZRG_GNU_FILE_GLOBS")?;
            let mut rules = Vec::new();
            for line in raw.to_str()?.split('\n').filter(|l| !l.is_empty()) {
                let (is_inc, pat) = if let Some(rest) = line.strip_prefix('+')
                {
                    (true, rest)
                } else if let Some(rest) = line.strip_prefix('-') {
                    (false, rest)
                } else {
                    continue;
                };
                let matcher = (!pat.contains('/')).then(|| GnuGlobPat {
                    raw: pat.to_owned(),
                    chars: pat.chars().collect(),
                    needs_char_mode: !pat.is_ascii()
                        || pat.contains(['?', '[', '\\']),
                });
                rules.push((is_inc, matcher));
            }
            let first_is_inc = rules.first()?.0;
            Some(GnuFileGlobs { default_include: !first_is_inc, rules })
        })
        .as_ref()
}

pub(crate) fn has_gnu_file_globs() -> bool {
    gnu_file_globs().is_some()
}

fn gnu_file_globs_allow(path: &Path) -> bool {
    let Some(globs) = gnu_file_globs() else { return true };
    let Some(fname) = path.file_name() else { return true };
    let name_bytes = fname.as_encoded_bytes();
    let mut name_chars: Option<Vec<char>> = None;
    let mut decision = None;
    for (is_inc, pat_opt) in &globs.rules {
        let Some(pat) = pat_opt else { continue };
        let matched = if !pat.needs_char_mode && name_bytes.is_ascii() {
            let chars = name_chars.get_or_insert_with(|| {
                name_bytes.iter().map(|&b| char::from(b)).collect()
            });
            posix_glob_chars(&pat.chars, chars)
        } else if let Some(fname_str) = fname.to_str() {
            let chars =
                name_chars.get_or_insert_with(|| fname_str.chars().collect());
            posix_glob_chars(&pat.chars, chars)
        } else {
            posix_glob_bytes(pat.raw.as_bytes(), name_bytes)
        };
        if matched {
            decision = Some(*is_inc);
        }
    }
    decision.unwrap_or(globs.default_include)
}

/// Whether GNU grep's `--include`/`--exclude` rules make it skip the entry
/// behind this walk error before ever opening it.
///
/// Command line arguments (depth 0) are opened before the rules apply, and
/// the rules never cover directories, so both are still reported.
pub(crate) fn gnu_file_globs_skip_error(err: &ignore::Error) -> bool {
    has_gnu_file_globs()
        && err.depth().is_some_and(|depth| depth > 0)
        && crate::messages::extract_ignore_error_path(err)
            .is_some_and(|p| !gnu_file_globs_allow(p) && !p.is_dir())
}

/// A builder for constructing things to search over.
#[derive(Clone, Debug)]
pub(crate) struct HaystackBuilder {
    strip_dot_prefix: bool,
}

impl HaystackBuilder {
    /// Return a new haystack builder with a default configuration.
    pub(crate) fn new() -> HaystackBuilder {
        HaystackBuilder { strip_dot_prefix: false }
    }

    /// Create a new haystack from a possibly missing directory entry.
    pub(crate) fn build_from_result(
        &self,
        result: Result<ignore::DirEntry, ignore::Error>,
    ) -> Option<Haystack> {
        match result {
            Ok(dent) => self.build(dent),
            Err(err) => {
                if !gnu_file_globs_skip_error(&err)
                    && !crate::messages::try_emit_gnu_loop_warning(&err)
                {
                    err_message!("{}", crate::messages::stderr_error(err));
                }
                None
            }
        }
    }

    /// Create a new haystack using this builder's configuration.
    fn build(&self, dent: ignore::DirEntry) -> Option<Haystack> {
        let hay = Haystack { dent, strip_dot_prefix: self.strip_dot_prefix };
        if let Some(err) = hay.dent.error() {
            ignore_message!("{}", crate::messages::stderr_error(err.clone()));
        }
        if hay.is_explicit() {
            if !hay.is_stdin() && !gnu_file_globs_allow(hay.dent.path()) {
                return None;
            }
            return Some(hay);
        }
        if hay.is_file() {
            return gnu_file_globs_allow(hay.dent.path()).then_some(hay);
        }
        if !hay.is_dir() {
            log::debug!(
                "ignoring {}: failed to pass haystack filter: \
                 file type: {:?}, metadata: {:?}",
                hay.dent.path().display(),
                hay.dent.file_type(),
                hay.dent.metadata()
            );
        }
        None
    }

    /// When enabled, if the haystack's file path starts with `./` then it is
    /// stripped.
    pub(crate) fn strip_dot_prefix(
        &mut self,
        yes: bool,
    ) -> &mut HaystackBuilder {
        self.strip_dot_prefix = yes;
        self
    }
}

/// A haystack is a thing we want to search.
#[derive(Clone, Debug)]
pub(crate) struct Haystack {
    dent: ignore::DirEntry,
    strip_dot_prefix: bool,
}

impl Haystack {
    /// Return the file path corresponding to this haystack.
    pub(crate) fn path(&self) -> &Path {
        if self.is_stdin() && crate::messages::is_gnu_grep_compat() {
            crate::messages::gnu_stdin_path()
        } else if self.strip_dot_prefix
            && let Ok(stripped) = self.dent.path().strip_prefix("./")
        {
            stripped
        } else {
            self.dent.path()
        }
    }

    /// Return the non-zero byte length of this haystack when already known
    /// from directory traversal without issuing an extra `stat` syscall.
    #[inline]
    pub(crate) fn known_len(&self) -> Option<u64> {
        self.dent.known_len()
    }

    /// Returns true when this haystack denotes an ordinary regular file (or a
    /// symlink resolving to one) without opening FIFOs or device nodes.
    #[cfg(unix)]
    pub(crate) fn is_probably_regular_file(&self) -> bool {
        if self.is_stdin() {
            return false;
        }
        if self.dent.file_type().is_some_and(|ft| ft.is_file()) {
            return true;
        }
        self.dent.path_is_symlink()
            && std::fs::metadata(self.dent.path()).is_ok_and(|m| m.is_file())
    }

    /// Returns true if and only if this entry corresponds to stdin.
    pub(crate) fn is_stdin(&self) -> bool {
        self.dent.is_stdin()
    }

    /// Returns true if and only if this entry corresponds to a haystack to
    /// search that was explicitly supplied by an end user.
    pub(crate) fn is_explicit(&self) -> bool {
        self.is_stdin() || (self.dent.depth() == 0 && !self.is_dir())
    }

    /// Returns true if and only if this haystack points to a directory after
    /// following symbolic links.
    fn is_dir(&self) -> bool {
        let Some(ft) = self.dent.file_type() else { return false };
        ft.is_dir() || (ft.is_symlink() && self.dent.path().is_dir())
    }

    /// Returns true if and only if this haystack points to a file.
    fn is_file(&self) -> bool {
        self.dent.file_type().is_some_and(|ft| ft.is_file())
    }
}
