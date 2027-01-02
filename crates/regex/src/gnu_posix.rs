#[cfg(any(target_os = "illumos", target_os = "solaris"))]
mod imp {
    use grep_matcher::Match;

    use crate::error::{Error, ErrorKind};

    #[derive(Clone, Debug)]
    pub(crate) struct GnuPosixRegex;

    impl GnuPosixRegex {
        pub(crate) fn new(
            _raw_patterns: &[String],
            _is_ere: bool,
            _icase: bool,
            _word: bool,
            _whole_line: bool,
        ) -> Result<GnuPosixRegex, Error> {
            Err(Error::new(ErrorKind::Regex(
                "POSIX locale regex unavailable on solarish".to_owned(),
            )))
        }

        pub(crate) fn find_in_line(
            &self,
            _line: &[u8],
            _at: usize,
        ) -> Option<Match> {
            None
        }
    }
}

#[cfg(not(any(target_os = "illumos", target_os = "solaris")))]
mod imp {
    use std::{
        cell::RefCell,
        ffi::CString,
        mem::MaybeUninit,
        sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        },
    };

    use grep_matcher::Match;

    use crate::{
        error::{Error, ErrorKind},
        matcher::{
            gnu_word_char_at, gnu_word_char_before, is_utf8_continuation,
            utf8_char_len_at,
        },
    };

    static NEXT_POSIX_SPEC_ID: AtomicU64 = AtomicU64::new(1);

    struct CompiledRegex {
        raw: libc::regex_t,
    }

    impl Drop for CompiledRegex {
        fn drop(&mut self) {
            // SAFETY: `self.raw` was initialized by a successful `libc::regcomp`.
            unsafe {
                libc::regfree(&mut self.raw);
            }
        }
    }

    thread_local! {
        static TLS_COMPILED: RefCell<Option<(u64, Vec<CompiledRegex>)>> =
            const { RefCell::new(None) };
        #[cfg(not(any(
            target_env = "gnu",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
        )))]
        static TLS_LINE_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }

    #[derive(Debug)]
    struct GnuPosixSpec {
        id: u64,
        patterns: Vec<(CString, libc::c_int)>,
        word: bool,
        whole_line: bool,
    }

    /// Locale-aware POSIX BRE/ERE line matcher backed by per-thread `libc::regex_t`
    /// instances so non-ASCII lines match host GNU `grep` (`LC_CTYPE`/`LC_COLLATE`)
    /// with zero cross-thread lock contention.
    #[derive(Clone, Debug)]
    pub(crate) struct GnuPosixRegex {
        spec: Arc<GnuPosixSpec>,
    }

    #[cfg(not(target_env = "gnu"))]
    fn uses_native_posix_bre(pat: &str, is_ere: bool) -> bool {
        !is_ere
            && (1..=9).any(|d| pat.contains(&format!("\\{d}")))
            && ![r"\|", r"\+", r"\?", r"\s", r"\S", r"\w", r"\W", r"\`", r"\'"]
                .iter()
                .any(|ext| pat.contains(ext))
    }

    #[cfg(not(target_env = "gnu"))]
    fn rewrite_portable_ere(pat: &str, is_ere: bool) -> String {
        let mut out = String::with_capacity(pat.len() + 16);
        let b = pat.as_bytes();
        let mut i = 0;
        let mut in_bracket = false;
        let mut at_branch_start = true;
        while i < b.len() {
            if in_bracket {
                if b[i] == b'['
                    && let Some(&d @ (b':' | b'.' | b'=')) = b.get(i + 1)
                    && let Some(rel) = b.get(i + 2..).and_then(|s| {
                        s.windows(2).position(|w| w == [d, b']'])
                    })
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
                at_branch_start = false;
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
                    's' => {
                        out.push_str("[[:space:]]");
                        at_branch_start = false;
                    }
                    'S' => {
                        out.push_str("[^[:space:]]");
                        at_branch_start = false;
                    }
                    'w' => {
                        out.push_str("[[:alnum:]_]");
                        at_branch_start = false;
                    }
                    'W' => {
                        out.push_str("[^[:alnum:]_]");
                        at_branch_start = false;
                    }
                    '`' => {
                        out.push('^');
                    }
                    '\'' => {
                        out.push('$');
                        at_branch_start = false;
                    }
                    '(' | ')' | '|' | '+' | '?' | '{' | '}' if !is_ere => {
                        out.push(nxt);
                        at_branch_start = matches!(nxt, '(' | '|');
                    }
                    _ => {
                        out.push('\\');
                        out.push(nxt);
                        at_branch_start = false;
                    }
                }
                i += 1 + nxt.len_utf8();
                continue;
            }
            let ch = pat[i..].chars().next().unwrap();
            let next_i = i + ch.len_utf8();
            if !is_ere {
                if matches!(ch, '(' | ')' | '|' | '+' | '?' | '{' | '}') {
                    out.push('\\');
                    out.push(ch);
                    at_branch_start = false;
                    i = next_i;
                    continue;
                }
                if ch == '^' {
                    if !at_branch_start {
                        out.push('\\');
                    }
                    out.push('^');
                    i = next_i;
                    continue;
                }
                if ch == '$' {
                    let at_branch_end = next_i == b.len()
                        || b.get(next_i..next_i + 2) == Some(b"\\|")
                        || b.get(next_i..next_i + 2) == Some(b"\\)");
                    if !at_branch_end {
                        out.push('\\');
                    }
                    out.push('$');
                    at_branch_start = false;
                    i = next_i;
                    continue;
                }
                if ch == '*' && at_branch_start {
                    out.push_str(r"\*");
                    at_branch_start = false;
                    i = next_i;
                    continue;
                }
            } else if matches!(ch, '(' | '|') {
                out.push(ch);
                at_branch_start = true;
                i = next_i;
                continue;
            } else if ch == '^' {
                out.push('^');
                i = next_i;
                continue;
            }
            out.push(ch);
            at_branch_start = false;
            i = next_i;
        }
        out
    }

    fn compile_spec(spec: &GnuPosixSpec) -> Result<Vec<CompiledRegex>, Error> {
        let mut compiled = Vec::with_capacity(spec.patterns.len());
        for (cpat, cflags) in &spec.patterns {
            let mut raw = MaybeUninit::<libc::regex_t>::zeroed();
            // SAFETY: `cpat` is a valid NUL-terminated C string and `raw` points to
            // writable storage for `regex_t`.
            let rc = unsafe {
                libc::regcomp(raw.as_mut_ptr(), cpat.as_ptr(), *cflags)
            };
            if rc != 0 {
                let mut errbuf = [0 as libc::c_char; 256];
                // SAFETY: `regerror` formats an error string into `errbuf` even when
                // `regcomp` failed. Per POSIX, `regfree` must NOT be called when
                // `regcomp` returned non-zero.
                let msg = unsafe {
                    libc::regerror(
                        rc,
                        raw.as_ptr(),
                        errbuf.as_mut_ptr(),
                        errbuf.len(),
                    );
                    std::ffi::CStr::from_ptr(errbuf.as_ptr())
                        .to_string_lossy()
                        .into_owned()
                };
                return Err(Error::new(ErrorKind::Regex(msg)));
            }
            // SAFETY: `rc == 0` guarantees `raw` is initialized.
            compiled.push(CompiledRegex { raw: unsafe { raw.assume_init() } });
        }
        Ok(compiled)
    }

    impl GnuPosixRegex {
        pub(crate) fn new(
            raw_patterns: &[String],
            is_ere: bool,
            icase: bool,
            word: bool,
            whole_line: bool,
        ) -> Result<GnuPosixRegex, Error> {
            let icase_flag = if icase { libc::REG_ICASE } else { 0 };
            let mut c_patterns = Vec::with_capacity(raw_patterns.len());
            let mut deferred_whole_line = false;
            for pat in raw_patterns {
                let has_backref =
                    (1..=9).any(|d| pat.contains(&format!("\\{d}")));
                if whole_line && has_backref {
                    deferred_whole_line = true;
                }
                #[cfg(target_env = "gnu")]
                let (effective, base_flag) = {
                    let eff = if whole_line && !has_backref {
                        if is_ere {
                            format!("^({pat})$")
                        } else {
                            format!(r"^\({pat}\)$")
                        }
                    } else {
                        pat.clone()
                    };
                    (eff, if is_ere { libc::REG_EXTENDED } else { 0 })
                };
                #[cfg(not(target_env = "gnu"))]
                let (effective, base_flag) =
                    if uses_native_posix_bre(pat, is_ere) {
                        (pat.clone(), 0)
                    } else {
                        let ere = rewrite_portable_ere(pat, is_ere);
                        let eff = if whole_line && !has_backref {
                            format!("^({ere})$")
                        } else {
                            ere
                        };
                        (eff, libc::REG_EXTENDED)
                    };
                let cstr = CString::new(effective).map_err(|_| {
                    Error::new(ErrorKind::Regex(
                        "NUL byte in POSIX pattern".to_owned(),
                    ))
                })?;
                c_patterns.push((cstr, base_flag | icase_flag));
            }

            let id = NEXT_POSIX_SPEC_ID.fetch_add(1, Ordering::Relaxed);
            let spec = Arc::new(GnuPosixSpec {
                id,
                patterns: c_patterns,
                word: word && !whole_line,
                whole_line: deferred_whole_line,
            });
            let initial = compile_spec(&spec)?;
            TLS_COMPILED.with(|slot| {
                *slot.borrow_mut() = Some((id, initial));
            });
            Ok(GnuPosixRegex { spec })
        }

        #[inline]
        fn exec_one(
            re: &CompiledRegex,
            line: &[u8],
            start: usize,
            end: usize,
        ) -> Option<(usize, usize)> {
            #[cfg(any(
                target_env = "gnu",
                target_os = "macos",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "openbsd",
            ))]
            {
                #[cfg(target_env = "gnu")]
                const REG_STARTEND: libc::c_int = 4;
                #[cfg(not(target_env = "gnu"))]
                const REG_STARTEND: libc::c_int = libc::REG_STARTEND;

                let so = libc::regoff_t::try_from(start).ok()?;
                let eo = libc::regoff_t::try_from(end).ok()?;
                let mut pmatch = libc::regmatch_t { rm_so: so, rm_eo: eo };
                #[cfg(target_env = "gnu")]
                let bol_flag = 0;
                #[cfg(not(target_env = "gnu"))]
                let bol_flag = if start > 0 { libc::REG_NOTBOL } else { 0 };
                let eol_flag =
                    if end < line.len() { libc::REG_NOTEOL } else { 0 };
                let ptr = if line.is_empty() {
                    c"".as_ptr()
                } else {
                    line.as_ptr().cast::<libc::c_char>()
                };
                // SAFETY: With `REG_STARTEND`, `regexec` bounds its scan to
                // `rm_so..rm_eo` within `line` without reading a trailing NUL.
                let rc = unsafe {
                    libc::regexec(
                        &re.raw,
                        ptr,
                        1,
                        &mut pmatch,
                        REG_STARTEND | bol_flag | eol_flag,
                    )
                };
                if rc == 0 {
                    let s = usize::try_from(pmatch.rm_so).ok()?;
                    let e = usize::try_from(pmatch.rm_eo).ok()?;
                    Some((s, e))
                } else {
                    None
                }
            }
            #[cfg(not(any(
                target_env = "gnu",
                target_os = "macos",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "openbsd",
            )))]
            {
                TLS_LINE_BUF.with(|buf_cell| {
                    let mut buf = buf_cell.borrow_mut();
                    buf.clear();
                    buf.reserve(end - start + 1);
                    for &b in &line[start..end] {
                        buf.push(if b == 0 { b'\n' } else { b });
                    }
                    buf.push(0);
                    let mut pmatch = libc::regmatch_t { rm_so: 0, rm_eo: 0 };
                    let bol_flag =
                        if start > 0 { libc::REG_NOTBOL } else { 0 };
                    let eol_flag =
                        if end < line.len() { libc::REG_NOTEOL } else { 0 };
                    // SAFETY: `buf` is NUL-terminated and has no interior NULs.
                    let rc = unsafe {
                        libc::regexec(
                            &re.raw,
                            buf.as_ptr().cast::<libc::c_char>(),
                            1,
                            &mut pmatch,
                            bol_flag | eol_flag,
                        )
                    };
                    if rc == 0 {
                        let s = start + usize::try_from(pmatch.rm_so).ok()?;
                        let e = start + usize::try_from(pmatch.rm_eo).ok()?;
                        Some((s, e))
                    } else {
                        None
                    }
                })
            }
        }

        fn exec_span(
            &self,
            line: &[u8],
            start: usize,
            end: usize,
        ) -> Option<(usize, usize)> {
            TLS_COMPILED.with(|slot| {
                let mut borrow = slot.borrow_mut();
                if borrow.as_ref().map(|(id, _)| *id) != Some(self.spec.id) {
                    let compiled = compile_spec(&self.spec).ok()?;
                    *borrow = Some((self.spec.id, compiled));
                }
                let (_, ref list) = *borrow.as_ref()?;
                let mut best: Option<(usize, usize)> = None;
                for re in list {
                    if let Some((s, e)) = Self::exec_one(re, line, start, end)
                    {
                        best = Some(match best {
                            None => (s, e),
                            Some((bs, be))
                                if s < bs || (s == bs && e > be) =>
                            {
                                (s, e)
                            }
                            Some(prev) => prev,
                        });
                    }
                }
                best
            })
        }

        /// Finds the leftmost-longest POSIX match in `line` (a single line with its
        /// line terminator stripped) starting at or after `at`.
        pub(crate) fn find_in_line(
            &self,
            line: &[u8],
            mut at: usize,
        ) -> Option<Match> {
            if self.spec.whole_line {
                if at > 0 {
                    return None;
                }
                return self
                    .exec_span(line, 0, line.len())
                    .filter(|&(s, e)| s == 0 && e == line.len())
                    .map(|(s, e)| Match::new(s, e));
            }
            if !self.spec.word {
                return self
                    .exec_span(line, at, line.len())
                    .map(|(s, e)| Match::new(s, e));
            }
            while at <= line.len() {
                let (start, longest_end) =
                    self.exec_span(line, at, line.len())?;
                at = start + utf8_char_len_at(line, start);
                if gnu_word_char_before(line, start) {
                    continue;
                }
                if !gnu_word_char_at(line, longest_end) {
                    return Some(Match::new(start, longest_end));
                }
                for end in (start..longest_end).rev() {
                    if !is_utf8_continuation(line[end])
                        && !gnu_word_char_at(line, end)
                        && self
                            .exec_span(line, start, end)
                            .is_some_and(|(s, e)| s == start && e == end)
                    {
                        return Some(Match::new(start, end));
                    }
                }
            }
            None
        }
    }
}

pub(crate) use imp::GnuPosixRegex;
