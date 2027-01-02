#![cfg_attr(not(unix), allow(dead_code))]
#![cfg_attr(not(feature = "pcre2"), allow(dead_code))]

/*!
Index target resolution, watcher filter specifications, and literal glob-suffix
extraction for [`HiArgs`].
*/

use std::path::{Path, PathBuf};

use crate::flags::{
    hiargs::{HiArgs, resolve_against_cwd},
    lowargs::{
        CaseMode, ContextMode, EncodingMode, IndexMode, Mode, SearchMode,
        SortModeKind,
    },
};

#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
pub(crate) enum PosDirSpec<'a> {
    Single(&'a str),
    Multi(Vec<Vec<u8>>),
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos")),
    allow(dead_code)
)]
#[derive(Default)]
pub(crate) struct WatcherFilterSpec<'a> {
    pub pos_dir: Option<PosDirSpec<'a>>,
    pub dir_pref_exact: bool,
    pub pos_names: Option<Vec<(bool, Vec<u8>)>>,
    pub pos_names_caseless: bool,
    pub approx_sufs: Option<&'a [Vec<u8>]>,
    pub neg_filter: Option<(u8, Vec<(bool, Vec<u8>)>)>,
    pub is_exact: bool,
}

/// A resolved CLI target for indexed directory or mixed file/directory execution.
#[derive(Clone, Debug)]
pub(crate) enum IndexTarget {
    Dir { user_root: PathBuf, canon_root: PathBuf },
    ExplicitFile { user_path: PathBuf },
}

#[inline]
fn is_clean_rel_dir_prefix(dir_part: &str, max_len: usize) -> bool {
    !dir_part.is_empty()
        && dir_part.len() <= max_len
        && !dir_part.starts_with('/')
        && dir_part
            .split('/')
            .all(|seg| !seg.starts_with('.') && is_plain_glob_literal(seg))
}

/// Expands a clean relative directory expression (`dir`, `a/b`, `{a,b}`, `crates/{core,regex}`)
/// into up to 16 deduplicated clean relative directory prefixes.
pub(crate) fn expand_clean_rel_dir_prefixes(
    dir_expr: &str,
    max_single_len: usize,
    out: &mut Vec<Vec<u8>>,
) -> bool {
    if dir_expr.is_empty()
        || dir_expr.ends_with(' ')
        || dir_expr.contains('\\')
    {
        return false;
    }
    if !dir_expr.contains('{') && !dir_expr.contains('}') {
        if !is_clean_rel_dir_prefix(dir_expr, max_single_len) {
            return false;
        }
        if !out.iter().any(|x| x.as_slice() == dir_expr.as_bytes()) {
            if out.len() >= 16 {
                return false;
            }
            out.push(dir_expr.as_bytes().to_vec());
        }
        return true;
    }
    let Some(open) = dir_expr.find('{') else { return false };
    let Some(close_rel) = dir_expr[open + 1..].find('}') else { return false };
    let (head, inner, tail) = (
        &dir_expr[..open],
        &dir_expr[open + 1..open + 1 + close_rel],
        &dir_expr[open + 2 + close_rel..],
    );
    if inner.is_empty()
        || inner.contains('{')
        || tail.contains('{')
        || tail.contains('}')
    {
        return false;
    }
    let start_len = out.len();
    let mut cand = String::with_capacity(dir_expr.len());
    for alt in inner.split(',') {
        cand.clear();
        cand.push_str(head);
        cand.push_str(alt);
        cand.push_str(tail);
        if !is_clean_rel_dir_prefix(&cand, 64) {
            out.truncate(start_len);
            return false;
        }
        if !out.iter().any(|x| x.as_slice() == cand.as_bytes()) {
            if out.len() >= 16 {
                out.truncate(start_len);
                return false;
            }
            out.push(cand.as_bytes().to_vec());
        }
    }
    out.len() > start_len
}

impl HiArgs {
    pub(crate) fn index_mode(&self) -> IndexMode {
        self.index_mode
    }

    pub(crate) fn watch_enabled(&self) -> bool {
        self.watch_enabled && self.index_mode != IndexMode::Disabled
    }

    pub(crate) fn globs(&self) -> &ignore::overrides::Override {
        &self.globs
    }

    pub(crate) fn effective_globs_empty(&self) -> bool {
        self.globs.is_empty() || self.globs_only_exclude_dotgit
    }

    pub(crate) fn raw_positive_globs(&self) -> &[String] {
        &self.raw_positive_globs
    }

    pub(crate) fn pcre2_pattern_spec(
        &self,
    ) -> (&[String], bool, bool, bool, bool) {
        (
            &self.patterns.patterns,
            self.fixed_strings,
            matches!(self.case, CaseMode::Insensitive),
            matches!(self.case, CaseMode::Smart),
            self.no_unicode,
        )
    }

    pub(crate) fn all_target_dirs(&self) -> Vec<PathBuf> {
        self.paths
            .paths
            .iter()
            .filter(|p| *p != Path::new("-"))
            .map(|p| resolve_against_cwd(&self.cwd, p))
            .filter(|p| p.is_dir())
            .collect()
    }

    pub(crate) fn required_basename_suffixes(&self) -> Option<&[Vec<u8>]> {
        self.required_basename_suffixes.as_deref()
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn max_depth(&self) -> Option<usize> {
        self.max_depth
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn positive_glob_dir_prefix(&self) -> Option<&str> {
        if self.hidden
            || self.glob_case_insensitive
            || !self.has_implicit_path()
            || self.raw_positive_globs.is_empty()
        {
            return None;
        }
        let mut common: Option<&str> = None;
        for g in &self.raw_positive_globs {
            if g.starts_with('/')
                || g.split('/')
                    .any(|seg| seg.is_empty() || seg.starts_with('.'))
            {
                return None;
            }
            let (dir_part, _) = g.rsplit_once('/')?;
            let mut plen = 0usize;
            for seg in dir_part.split('/') {
                if seg.bytes().any(|b| {
                    matches!(
                        b,
                        b'*' | b'?' | b'[' | b']' | b'{' | b'}' | b'\\'
                    )
                }) {
                    break;
                }
                plen =
                    if plen == 0 { seg.len() } else { plen + 1 + seg.len() };
            }
            if plen == 0 {
                return None;
            }
            let lit = &dir_part[..plen];
            common = Some(match common {
                None => lit,
                Some(prev) => {
                    let mut shared = 0usize;
                    for (a, b) in prev.split('/').zip(lit.split('/')) {
                        if a != b {
                            break;
                        }
                        shared = if shared == 0 {
                            a.len()
                        } else {
                            shared + 1 + a.len()
                        };
                    }
                    if shared == 0 {
                        return None;
                    }
                    &prev[..shared]
                }
            });
        }
        common.filter(|s| !s.is_empty())
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn positive_glob_dir_spec(&self) -> Option<PosDirSpec<'_>> {
        if let Some(single) = self.positive_glob_dir_prefix() {
            return Some(PosDirSpec::Single(single));
        }
        if self.hidden
            || self.glob_case_insensitive
            || !self.has_implicit_path()
            || self.raw_positive_globs.is_empty()
        {
            return None;
        }
        let mut prefs = Vec::with_capacity(self.raw_positive_globs.len());
        for g in &self.raw_positive_globs {
            if g.starts_with('/')
                || g.split('/')
                    .any(|seg| seg.is_empty() || seg.starts_with('.'))
            {
                return None;
            }
            let (dir_part, _) = g.rsplit_once('/')?;
            let lead = literal_dir_lead_before_wildcard(dir_part);
            if !expand_clean_rel_dir_prefixes(lead, 64, &mut prefs) {
                return None;
            }
        }
        (!prefs.is_empty()).then_some(PosDirSpec::Multi(prefs))
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn can_watcher_eval_whitelist_globs(&self) -> bool {
        !self.hidden
            && !self.raw_positive_globs.is_empty()
            && (self.watcher_filter_spec().is_exact
                || (!self.glob_case_insensitive
                    && ((self.required_basename_suffixes.is_some()
                        && self.raw_positive_globs.iter().all(|g| {
                            !g.split('/').any(|seg| {
                                seg.starts_with('.')
                                    || seg.starts_with("{.")
                                    || seg.contains(",.")
                                    || matches!(
                                        seg.as_bytes().first(),
                                        Some(b'?' | b'[')
                                    )
                            })
                        }))
                        || self.positive_glob_dir_spec().is_some())))
    }

    pub(crate) fn exact_watcher_wildcard_suffixes(
        &self,
    ) -> Option<&[Vec<u8>]> {
        let exact_types = self.effective_globs_empty()
            && self.types.has_selected()
            && !self.types.has_negated()
            && self.types.selected_globs().all(|g| {
                g.strip_prefix('*').is_some_and(|s| {
                    !s.is_empty() && !s.contains('/') && !s.contains('*')
                })
            });
        let exact_globs = self.types.is_empty()
            && !self.raw_positive_globs.is_empty()
            && self.globs.num_whitelists() > 0
            && self.globs.num_ignores() == 0
            && self.raw_positive_globs.iter().all(|g| {
                let t = g.trim_start_matches("**/");
                !t.contains('/')
                    && !t.starts_with('.')
                    && t.strip_prefix('*')
                        .is_some_and(|s| !s.is_empty() && !s.contains('*'))
            });
        (exact_types || exact_globs)
            .then(|| self.required_basename_suffixes())
            .flatten()
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn extract_exact_neg_glob_filter_inner(
        &self,
    ) -> Option<(u8, Vec<(bool, Vec<u8>)>)> {
        if self.hidden
            || self.glob_case_insensitive
            || self.effective_globs_empty()
            || self.raw_negative_globs.is_empty()
            || !self.pos_globs_precede_neg_globs
            || !self
                .raw_negative_globs
                .iter()
                .all(|g| !g.starts_with('!') && !g.starts_with('#'))
        {
            return None;
        }
        if self.raw_negative_globs.iter().all(|g| {
            let t = g.trim_start_matches("**/");
            !t.contains('/') && !t.starts_with('.')
        }) && let Some(v) = extract_exact_watcher_name_pats(
            self.raw_negative_globs
                .iter()
                .map(|g| g.trim_start_matches("**/")),
        )
        .filter(|v| v.iter().all(|(ex, b)| !(*ex && b.starts_with(b"."))))
        {
            return Some((4, v));
        }
        if self.has_implicit_path() {
            if self.raw_negative_globs.iter().all(|g| {
                !g.ends_with(' ')
                    && !g.contains('\\')
                    && g.strip_prefix("**/")
                        .and_then(|s| s.strip_suffix("/**"))
                        .is_some_and(|seg| {
                            !seg.is_empty()
                                && !seg.contains('/')
                                && !seg.starts_with('.')
                        })
            }) && let Some(v) = extract_exact_watcher_name_pats(
                self.raw_negative_globs.iter().filter_map(|g| {
                    g.strip_prefix("**/").and_then(|s| s.strip_suffix("/**"))
                }),
            )
            .filter(|v| v.iter().all(|(ex, b)| !(*ex && b.starts_with(b"."))))
            {
                return Some((7, v));
            }
            let mut prefs = Vec::with_capacity(self.raw_negative_globs.len());
            for g in &self.raw_negative_globs {
                let Some((dir_part, "**")) = g.rsplit_once('/') else {
                    return None;
                };
                if g.ends_with(' ')
                    || g.contains('\\')
                    || !expand_clean_rel_dir_prefixes(dir_part, 64, &mut prefs)
                {
                    return None;
                }
            }
            if !prefs.is_empty() {
                return Some((
                    5,
                    prefs.into_iter().map(|b| (false, b)).collect(),
                ));
            }
        }
        None
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    fn extract_exact_neg_glob_filter(
        &self,
    ) -> Option<(u8, Vec<(bool, Vec<u8>)>)> {
        if !self.raw_positive_globs.is_empty()
            || self.globs.num_whitelists() != 0
        {
            return None;
        }
        self.extract_exact_neg_glob_filter_inner()
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn watcher_filter_spec(&self) -> WatcherFilterSpec<'_> {
        if self.effective_globs_empty() && self.types.is_empty() {
            return WatcherFilterSpec { is_exact: true, ..Default::default() };
        }
        if !self.raw_positive_globs.is_empty()
            && self.globs.num_whitelists() > 0
        {
            if !self.hidden
                && !self.glob_case_insensitive
                && self.types.is_empty()
            {
                let neg_opt = if self.globs.num_ignores() == 0 {
                    Some(None)
                } else {
                    self.extract_exact_neg_glob_filter_inner().map(Some)
                };
                if let Some(neg_filter) = neg_opt {
                    if self.raw_positive_globs.iter().all(|g| {
                        let t = g.trim_start_matches("**/");
                        !t.contains('/') && !t.starts_with('.')
                    }) && let Some(pats) = extract_exact_watcher_name_pats(
                        self.raw_positive_globs
                            .iter()
                            .map(|g| g.trim_start_matches("**/")),
                    )
                    .filter(|v| {
                        v.iter().all(|(ex, b)| !(*ex && b.starts_with(b".")))
                    }) {
                        return WatcherFilterSpec {
                            pos_names: Some(pats),
                            neg_filter,
                            is_exact: true,
                            ..Default::default()
                        };
                    }
                    if self.has_implicit_path() {
                        if self.raw_positive_globs.len() == 1 {
                            let g = self.raw_positive_globs[0].as_str();
                            if !g.ends_with(' ')
                                && !g.contains('\\')
                                && let Some((dir_part, "**")) =
                                    g.rsplit_once('/')
                                && is_clean_rel_dir_prefix(dir_part, 2048)
                            {
                                return WatcherFilterSpec {
                                    pos_dir: Some(PosDirSpec::Single(
                                        dir_part,
                                    )),
                                    dir_pref_exact: true,
                                    neg_filter,
                                    is_exact: true,
                                    ..Default::default()
                                };
                            }
                        }
                        let mut multi_dirs =
                            Vec::with_capacity(self.raw_positive_globs.len());
                        let all_dir_all = self.raw_positive_globs.iter().all(|g| {
                            !g.ends_with(' ')
                                && !g.contains('\\')
                                && g.rsplit_once('/').is_some_and(|(dir_part, rest)| {
                                    rest == "**"
                                        && expand_clean_rel_dir_prefixes(dir_part, 64, &mut multi_dirs)
                                })
                        });
                        if all_dir_all && !multi_dirs.is_empty() {
                            return WatcherFilterSpec {
                                pos_dir: Some(PosDirSpec::Multi(multi_dirs)),
                                dir_pref_exact: true,
                                neg_filter,
                                is_exact: true,
                                ..Default::default()
                            };
                        }
                        let mut first_dir: Option<&str> = None;
                        let mut first_tail: Option<&str> = None;
                        let (mut same_dir, mut same_tail, mut all_dir_ext) =
                            (true, true, true);
                        let mut dir_prefs =
                            Vec::with_capacity(self.raw_positive_globs.len());
                        let mut tails: Vec<&str> =
                            Vec::with_capacity(self.raw_positive_globs.len());
                        for g in &self.raw_positive_globs {
                            let Some((dir_part, tail)) = g.split_once("/**/")
                            else {
                                all_dir_ext = false;
                                break;
                            };
                            if g.ends_with(' ')
                                || g.contains('\\')
                                || tail.contains('/')
                                || tail.starts_with('.')
                            {
                                all_dir_ext = false;
                                break;
                            }
                            if let Some(prev_d) = first_dir {
                                same_dir &= prev_d == dir_part;
                            } else {
                                first_dir = Some(dir_part);
                            }
                            if let Some(prev_t) = first_tail {
                                same_tail &= prev_t == tail;
                            } else {
                                first_tail = Some(tail);
                            }
                            tails.push(tail);
                        }
                        if all_dir_ext
                            && (same_dir || same_tail)
                            && let Some(pats) =
                                extract_exact_watcher_name_pats(tails).filter(
                                    |v| {
                                        v.iter().all(|(ex, b)| {
                                            !(*ex && b.starts_with(b"."))
                                        })
                                    },
                                )
                        {
                            if same_dir
                                && let Some(dir_part) = first_dir
                                && is_clean_rel_dir_prefix(dir_part, 2048)
                            {
                                return WatcherFilterSpec {
                                    pos_dir: Some(PosDirSpec::Single(
                                        dir_part,
                                    )),
                                    dir_pref_exact: true,
                                    pos_names: Some(pats),
                                    neg_filter,
                                    is_exact: true,
                                    ..Default::default()
                                };
                            }
                            let dirs_ok =
                                self.raw_positive_globs.iter().all(|g| {
                                    g.split_once("/**/").is_some_and(
                                        |(dir_part, _)| {
                                            expand_clean_rel_dir_prefixes(
                                                dir_part,
                                                64,
                                                &mut dir_prefs,
                                            )
                                        },
                                    )
                                });
                            if dirs_ok && !dir_prefs.is_empty() {
                                return WatcherFilterSpec {
                                    pos_dir: Some(PosDirSpec::Multi(
                                        dir_prefs,
                                    )),
                                    dir_pref_exact: true,
                                    pos_names: Some(pats),
                                    neg_filter,
                                    is_exact: true,
                                    ..Default::default()
                                };
                            }
                        }
                    }
                }
            } else if !self.hidden
                && self.all_globs_case_insensitive
                && self.types.is_empty()
                && self.globs.num_ignores() == 0
                && self.raw_positive_globs.iter().all(|g| {
                    let t = g.trim_start_matches("**/");
                    g.is_ascii() && !t.contains('/') && !t.starts_with('.')
                })
                && let Some(pats) = extract_exact_watcher_name_pats(
                    self.raw_positive_globs
                        .iter()
                        .map(|g| g.trim_start_matches("**/")),
                )
                .filter(|v| {
                    v.iter().all(|(ex, b)| !(*ex && b.starts_with(b".")))
                })
            {
                return WatcherFilterSpec {
                    pos_names: Some(pats),
                    pos_names_caseless: true,
                    is_exact: true,
                    ..Default::default()
                };
            }
            return WatcherFilterSpec {
                pos_dir: self.positive_glob_dir_spec(),
                approx_sufs: self.required_basename_suffixes(),
                ..Default::default()
            };
        }
        if self.types.has_selected()
            && !self.types.has_negated()
            && self.raw_positive_globs.is_empty()
            && self.globs.num_whitelists() == 0
        {
            if !self.hidden && !self.glob_case_insensitive {
                if let Some(pats) = extract_exact_watcher_name_pats(
                    self.types.selected_globs(),
                ) {
                    if self.effective_globs_empty() {
                        return WatcherFilterSpec {
                            pos_names: Some(pats),
                            is_exact: true,
                            ..Default::default()
                        };
                    }
                    if let Some(neg) = self.extract_exact_neg_glob_filter() {
                        return WatcherFilterSpec {
                            pos_names: Some(pats),
                            neg_filter: Some(neg),
                            is_exact: true,
                            ..Default::default()
                        };
                    }
                }
            }
            return WatcherFilterSpec {
                approx_sufs: self.required_basename_suffixes(),
                ..Default::default()
            };
        }
        if !self.hidden
            && !self.types.has_selected()
            && self.raw_positive_globs.is_empty()
            && self.globs.num_whitelists() == 0
        {
            if self.effective_globs_empty() && self.types.has_negated() {
                if let Some(v) =
                    extract_exact_watcher_name_pats(self.types.negated_globs())
                {
                    return WatcherFilterSpec {
                        neg_filter: Some((3, v)),
                        is_exact: true,
                        ..Default::default()
                    };
                }
            } else if self.types.is_empty()
                && let Some(neg) = self.extract_exact_neg_glob_filter()
            {
                return WatcherFilterSpec {
                    neg_filter: Some(neg),
                    is_exact: true,
                    ..Default::default()
                };
            }
        }
        WatcherFilterSpec::default()
    }

    pub(crate) fn raw_cli_paths(&self) -> &[PathBuf] {
        &self.paths.paths
    }

    #[inline]
    pub(crate) fn is_explicit_files_only(&self) -> bool {
        self.paths.is_explicit_files_only
    }

    pub(crate) fn cwd_for_status(&self) -> Option<PathBuf> {
        (!crate::safety_guard::is_umbrella_dir(&self.cwd))
            .then(|| self.cwd.clone())
    }

    pub(crate) fn first_target_dir(&self) -> Option<PathBuf> {
        let p = self.paths.paths.first().filter(|p| *p != Path::new("-"))?;
        let resolved = resolve_against_cwd(&self.cwd, p);
        resolved.is_dir().then_some(resolved)
    }

    fn targets_to_dir_roots(
        targets: &[IndexTarget],
    ) -> Option<Vec<(PathBuf, PathBuf)>> {
        let roots: Vec<(PathBuf, PathBuf)> = targets
            .iter()
            .filter_map(|t| match t {
                IndexTarget::Dir { user_root, canon_root } => {
                    Some((user_root.clone(), canon_root.clone()))
                }
                IndexTarget::ExplicitFile { .. } => None,
            })
            .collect();
        (!roots.is_empty()).then_some(roots)
    }

    fn cached_targets(&self) -> Option<&[IndexTarget]> {
        self.cached_index_targets
            .get_or_init(|| self.compute_index_targets())
            .as_deref()
    }

    fn compute_index_targets(&self) -> Option<Vec<IndexTarget>> {
        use crate::telemetry as tel;
        if self.index_mode == IndexMode::Disabled {
            tel::record_index_miss(tel::MISS_DISABLED);
            return None;
        }
        if self.paths.is_explicit_files_only
            || crate::haystack::has_gnu_file_globs()
        {
            return None;
        }
        if self.paths.paths.is_empty() || self.paths.paths.len() > 64 {
            tel::record_index_miss(tel::MISS_MULTI_OR_FILE);
            return None;
        }
        match self.mode {
            Mode::Search(search_mode) => {
                if matches!(search_mode, SearchMode::FilesWithoutMatch)
                    || self.invert_match
                    || self.include_zero
                    || matches!(self.context, ContextMode::Passthru)
                    || self
                        .sort
                        .as_ref()
                        .is_some_and(|s| !matches!(s.kind, SortModeKind::Path))
                    || (self.stats.is_some() && self.quit_after_match())
                {
                    tel::record_index_miss(tel::MISS_INVERT_OR_MODE);
                    return None;
                }
            }
            Mode::Files => {}
            _ => return None,
        }
        if !self.ignore_file.is_empty() || self.ignore_file_case_insensitive {
            tel::record_index_miss(tel::MISS_IGNORE_FILE);
            return None;
        }
        if self.one_file_system
            || self.max_depth.is_some_and(|d| d == 0 || self.hidden)
        {
            tel::record_index_miss(tel::MISS_MAX_DEPTH);
            return None;
        }
        if matches!(self.mode, Mode::Search(_))
            && (!self.implicit_quits_on_nul()
                || self.pre.is_some()
                || self.search_zip
                || !matches!(
                    self.encoding,
                    EncodingMode::Auto | EncodingMode::Disabled
                ))
        {
            tel::record_index_miss(tel::MISS_BINARY_OR_ZIP);
            return None;
        }
        if self.no_ignore_dot
            || self.no_ignore_exclude
            || self.no_ignore_files
            || self.no_ignore_global
            || self.no_ignore_parent
            || self.no_ignore_vcs
            || self.no_require_git
        {
            tel::record_index_miss(tel::MISS_NO_IGNORE);
            return None;
        }
        if crate::messages::is_gnu_grep_compat() && self.quiet() {
            return None;
        }

        let n = self.paths.paths.len();
        let (mut targets, mut dir_canons) = (
            Vec::with_capacity(n),
            Vec::with_capacity(if n > 1 { n } else { 0 }),
        );
        for user_path in &self.paths.paths {
            if user_path.as_os_str().is_empty() || user_path == Path::new("-")
            {
                tel::record_index_miss(tel::MISS_MULTI_OR_FILE);
                return None;
            }
            #[cfg(target_os = "linux")]
            if self.cwd_is_kernel_canonical
                && matches!(user_path.to_str(), Some("." | "./"))
            {
                use std::os::unix::fs::MetadataExt;
                if let (Ok(dm), Ok(cm)) = (
                    std::fs::metadata("."),
                    std::fs::symlink_metadata(&self.cwd),
                ) && dm.is_dir()
                    && cm.is_dir()
                    && (dm.dev(), dm.ino()) == (cm.dev(), cm.ino())
                {
                    if crate::trigram_index::is_pseudo_fs_root(&self.cwd) {
                        return None;
                    }
                    let canon = self.cwd.clone();
                    if n > 1 {
                        dir_canons.push(canon.clone());
                    }
                    targets.push(IndexTarget::Dir {
                        user_root: user_path.clone(),
                        canon_root: canon,
                    });
                    continue;
                }
            }
            let resolved = resolve_against_cwd(&self.cwd, user_path);
            if let Some((_, pre_canon)) =
                self.paths.canon_dirs.iter().find(|(r, _)| r == &resolved)
            {
                #[cfg(any(unix, windows))]
                if crate::trigram_index::is_pseudo_fs_root(pre_canon) {
                    return None;
                }
                if n > 1 {
                    dir_canons.push(pre_canon.clone());
                }
                targets.push(IndexTarget::Dir {
                    user_root: user_path.clone(),
                    canon_root: pre_canon.clone(),
                });
                continue;
            }
            let Ok(meta) = std::fs::metadata(&resolved) else {
                if n > 1 {
                    tel::record_index_miss(tel::MISS_MULTI_OR_FILE);
                }
                return None;
            };
            if meta.is_dir() {
                #[cfg(any(unix, windows))]
                let canon_res =
                    crate::trigram_index::canonicalize_clean(&resolved);
                #[cfg(not(any(unix, windows)))]
                let canon_res = std::fs::canonicalize(&resolved);
                let Ok(canon) = canon_res else {
                    if n > 1 {
                        tel::record_index_miss(tel::MISS_MULTI_OR_FILE);
                    }
                    return None;
                };
                #[cfg(any(unix, windows))]
                if crate::trigram_index::is_pseudo_fs_root(&canon) {
                    return None;
                }
                if n > 1 {
                    dir_canons.push(canon.clone());
                }
                targets.push(IndexTarget::Dir {
                    user_root: user_path.clone(),
                    canon_root: canon,
                });
            } else if meta.is_file() {
                targets.push(IndexTarget::ExplicitFile {
                    user_path: user_path.clone(),
                });
            } else {
                tel::record_index_miss(tel::MISS_MULTI_OR_FILE);
                return None;
            }
        }
        if !targets.iter().any(|t| matches!(t, IndexTarget::Dir { .. })) {
            return None;
        }
        for i in 0..dir_canons.len() {
            for j in (i + 1)..dir_canons.len() {
                if dir_canons[i].starts_with(&dir_canons[j])
                    || dir_canons[j].starts_with(&dir_canons[i])
                {
                    tel::record_index_miss(tel::MISS_MULTI_OR_FILE);
                    return None;
                }
            }
        }
        Some(targets)
    }

    pub(crate) fn eligible_index_targets(&self) -> Option<&[IndexTarget]> {
        matches!(self.mode, Mode::Search(_))
            .then(|| self.cached_targets())
            .flatten()
    }

    pub(crate) fn eligible_index_roots(
        &self,
    ) -> Option<Vec<(PathBuf, PathBuf)>> {
        matches!(self.mode, Mode::Search(_))
            .then(|| Self::targets_to_dir_roots(self.cached_targets()?))
            .flatten()
    }

    pub(crate) fn implicit_quits_on_nul(&self) -> bool {
        self.binary.implicit == grep::searcher::BinaryDetection::quit(b'\x00')
    }

    pub(crate) fn explicit_quits_on_nul(&self) -> bool {
        self.binary.explicit == grep::searcher::BinaryDetection::quit(b'\x00')
    }

    pub(crate) fn eligible_files_index_targets(
        &self,
    ) -> Option<&[IndexTarget]> {
        matches!(self.mode, Mode::Files)
            .then(|| self.cached_targets())
            .flatten()
    }

    pub(crate) fn eligible_files_index_roots(
        &self,
    ) -> Option<Vec<(PathBuf, PathBuf)>> {
        matches!(self.mode, Mode::Files)
            .then(|| Self::targets_to_dir_roots(self.cached_targets()?))
            .flatten()
    }
}

#[inline]
fn is_glob_meta_byte(b: u8) -> bool {
    matches!(b, b'*' | b'?' | b'[' | b']' | b'{' | b'}' | b'\\' | b'/')
}

#[inline]
fn is_plain_glob_literal(s: &str) -> bool {
    !s.is_empty() && !s.bytes().any(is_glob_meta_byte)
}

/// Expands a wildcard-free glob fragment containing plain text, at most one `{a,b}` brace group,
/// and up to 3 literal ASCII bracket classes (`[chH]`, `[Mm]`, excluding ranges/negations).
fn expand_simple_glob_body(
    rem: &str,
    prefix: &mut String,
    bracket_depth: usize,
    used_braces: bool,
    on_lit: &mut dyn FnMut(&str) -> bool,
) -> bool {
    let Some(i) = rem.bytes().position(is_glob_meta_byte) else {
        let orig = prefix.len();
        prefix.push_str(rem);
        let ok = on_lit(prefix);
        prefix.truncate(orig);
        return ok;
    };
    let orig = prefix.len();
    prefix.push_str(&rem[..i]);
    let mid = prefix.len();
    let ok = match rem.as_bytes()[i] {
        b'[' if bracket_depth < 3 => {
            let Some(close_rel) = rem[i + 1..].find(']') else {
                prefix.truncate(orig);
                return false;
            };
            let (cls, tail) =
                (&rem[i + 1..i + 1 + close_rel], &rem[i + 2 + close_rel..]);
            if cls.is_empty()
                || cls.len() > 8
                || !cls.is_ascii()
                || cls.bytes().any(|b| {
                    matches!(b, b'!' | b'^' | b'-') || is_glob_meta_byte(b)
                })
            {
                prefix.truncate(orig);
                return false;
            }
            cls.chars().all(|ch| {
                prefix.truncate(mid);
                prefix.push(ch);
                expand_simple_glob_body(
                    tail,
                    prefix,
                    bracket_depth + 1,
                    used_braces,
                    on_lit,
                )
            })
        }
        b'{' if !used_braces => {
            let Some(close_rel) = rem[i + 1..].find('}') else {
                prefix.truncate(orig);
                return false;
            };
            let (inner, tail) =
                (&rem[i + 1..i + 1 + close_rel], &rem[i + 2 + close_rel..]);
            if inner.is_empty()
                || inner.contains('{')
                || tail.contains('{')
                || tail.contains('}')
            {
                prefix.truncate(orig);
                return false;
            }
            inner.split(',').all(|alt| {
                if alt.is_empty() {
                    if mid == 0 && tail.is_empty() {
                        return false;
                    }
                } else if !is_plain_glob_literal(alt) {
                    return false;
                }
                prefix.truncate(mid);
                prefix.push_str(alt);
                expand_simple_glob_body(
                    tail,
                    prefix,
                    bracket_depth,
                    true,
                    on_lit,
                )
            })
        }
        _ => false,
    };
    prefix.truncate(orig);
    ok
}

/// Extracts exact basename match rules (`(is_exact_basename, bytes)`) when every glob expands to
/// `<= 48` suffixes (`*.ext`, `*.{a,b}`, `*.[chH]`) or exact basenames (`Cargo.lock`, `[Mm]akefile`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn extract_exact_watcher_name_pats<'a>(
    globs: impl IntoIterator<Item = &'a str>,
) -> Option<Vec<(bool, Vec<u8>)>> {
    let (mut out, mut scratch) =
        (Vec::with_capacity(8), String::with_capacity(32));
    for g in globs {
        if g.is_empty()
            || g.contains('/')
            || g.ends_with(' ')
            || g.contains('\\')
        {
            return None;
        }
        let (exact_base, body) = match g.strip_prefix('*') {
            Some(rest) if !rest.is_empty() && !rest.contains('*') => {
                (false, rest)
            }
            Some(_) => return None,
            None if !g.contains('*') => (true, g),
            None => return None,
        };
        if !expand_simple_glob_body(body, &mut scratch, 0, false, &mut |s| {
            if s.is_empty()
                || s.len() > 64
                || (exact_base && matches!(s, "." | ".."))
            {
                return false;
            }
            let item = (exact_base, s.as_bytes().to_vec());
            if !out.contains(&item) {
                out.push(item);
            }
            out.len() <= 48
        }) {
            return None;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// If EVERY positive `-g` / `-t` glob requires a filename ending in one of `<= 48` exact literal
/// suffixes (such as `*.py`, `src/**/*.{ts,tsx}`, `*.[chH]`, or `Cargo.toml`), returns those
/// deduplicated suffixes so non-matching filenames are rejected by a 2-ns byte suffix compare.
pub(super) fn extract_required_basename_suffixes<'a>(
    raw_positive_globs: impl IntoIterator<Item = &'a str>,
) -> Option<Vec<Vec<u8>>> {
    let (mut out, mut scratch) =
        (Vec::with_capacity(8), String::with_capacity(32));
    for g in raw_positive_globs {
        if g.is_empty()
            || g.ends_with('/')
            || g.ends_with(' ')
            || g.contains('\\')
        {
            return None;
        }
        let seg = g.rsplit('/').next()?;
        if seg.is_empty() || seg == "*" || seg == "**" {
            return None;
        }
        let after_star = seg.rsplit('*').next()?;
        if after_star.is_empty()
            || !expand_simple_glob_body(
                after_star,
                &mut scratch,
                0,
                false,
                &mut |s| {
                    if s.is_empty() || s.len() > 64 {
                        return false;
                    }
                    let b = s.as_bytes().to_vec();
                    if !out.contains(&b) {
                        out.push(b);
                    }
                    out.len() <= 48
                },
            )
        {
            return None;
        }
    }
    (!out.is_empty()).then_some(out)
}

#[inline]
fn literal_dir_lead_before_wildcard(dir_part: &str) -> &str {
    match dir_part.find(['*', '?', '[']) {
        Some(p) => dir_part[..p].rsplit_once('/').map_or("", |(par, _)| par),
        None => dir_part,
    }
    .trim_end_matches('/')
}

#[cfg(test)]
mod glob_dir_spec_tests {
    use super::literal_dir_lead_before_wildcard;

    #[test]
    fn wildcard_segment_prefix_is_not_truncated_into_literal_dir() {
        assert_eq!(literal_dir_lead_before_wildcard("src*/**"), "");
        assert_eq!(
            literal_dir_lead_before_wildcard("crates/src*/**"),
            "crates"
        );
        assert_eq!(
            literal_dir_lead_before_wildcard("{crates,tests}/src*/**"),
            "{crates,tests}"
        );
        assert_eq!(
            literal_dir_lead_before_wildcard("crates/core/**"),
            "crates/core"
        );
    }
}
