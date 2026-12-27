// This module provides a data structure, `Ignore`, that connects "directory
// traversal" with "ignore matchers." Specifically, it knows about gitignore
// semantics and precedence, and is organized based on directory hierarchy.
// Namely, every matcher logically corresponds to ignore rules from a single
// directory, and points to the matcher for its corresponding parent directory.
// In this sense, `Ignore` is a *persistent* data structure.

use std::{
    collections::HashMap,
    ffi::{OsStr, OsString},
    fs::{self, FileType},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, RwLock, Weak},
};

use crate::{
    Error, Match, PartialErrorBuilder,
    gitignore::{self, Gitignore, GitignoreBuilder},
    overrides::{self, Override},
    pathutil::{is_hidden_entry, strip_prefix},
    types::{self, Types},
    walk::DirEntry,
};

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub(crate) struct IgnoreMatch<'a>(IgnoreMatchInner<'a>);

#[derive(Clone, Debug)]
#[allow(dead_code)]
enum IgnoreMatchInner<'a> {
    Override(overrides::Glob<'a>),
    Gitignore(&'a gitignore::Glob),
    Types(types::Glob<'a>),
    Hidden,
}

impl<'a> IgnoreMatch<'a> {
    fn overrides(x: overrides::Glob<'a>) -> IgnoreMatch<'a> {
        IgnoreMatch(IgnoreMatchInner::Override(x))
    }
    fn gitignore(x: &'a gitignore::Glob) -> IgnoreMatch<'a> {
        IgnoreMatch(IgnoreMatchInner::Gitignore(x))
    }
    fn types(x: types::Glob<'a>) -> IgnoreMatch<'a> {
        IgnoreMatch(IgnoreMatchInner::Types(x))
    }
    fn hidden() -> IgnoreMatch<'static> {
        IgnoreMatch(IgnoreMatchInner::Hidden)
    }
}

#[derive(Clone, Copy, Debug)]
struct IgnoreOptions {
    hidden: bool,
    ignore: bool,
    parents: bool,
    git_global: bool,
    git_ignore: bool,
    git_exclude: bool,
    ignore_case_insensitive: bool,
    require_git: bool,
    follow_links: bool,
}

/// Ignore is a matcher useful for recursively walking one or more directories.
#[derive(Clone, Debug)]
pub(crate) struct Ignore {
    inner: Arc<IgnoreInner>,
    // Parent matchers are cached independently of the path being walked, so
    // each search root keeps its own canonical base path for rewriting.
    absolute_base: Option<Arc<PathBuf>>,
}

#[derive(Clone, Debug)]
struct IgnoreInner {
    compiled: Arc<RwLock<HashMap<OsString, Weak<IgnoreInner>>>>,
    dir: Arc<PathBuf>,
    walk_root_dir: Option<Arc<PathBuf>>,
    overrides: Arc<Override>,
    types: Arc<Types>,
    parent: Option<Arc<IgnoreInner>>,
    is_absolute_parent: bool,
    has_absolute_parent_rules: bool,
    global_gitignores_relative_to: Option<PathBuf>,
    explicit_ignores: Arc<Vec<Gitignore>>,
    custom_ignore_filenames: Arc<Vec<OsString>>,
    custom_ignore_matcher: Gitignore,
    ignore_matcher: Gitignore,
    git_global_matcher: Arc<Gitignore>,
    git_global_has_include_if: bool,
    git_ignore_matcher: Gitignore,
    git_exclude_matcher: Gitignore,
    has_git: bool,
    any_git: bool,
    is_git_boundary: bool,
    opts: IgnoreOptions,
}

impl Ignore {
    #[cfg(test)]
    pub(crate) fn path(&self) -> &Path {
        &self.inner.dir
    }

    pub(crate) fn is_root(&self) -> bool {
        self.inner.parent.is_none()
    }

    pub(crate) fn add_parents<P: AsRef<Path>>(
        &self,
        path: P,
    ) -> (Ignore, Option<Error>) {
        if !self.inner.opts.parents
            && !self.inner.opts.git_ignore
            && !self.inner.opts.git_exclude
            && !self.inner.opts.git_global
            && !self.inner.opts.follow_links
        {
            return (self.clone(), None);
        }
        if !self.is_root() {
            panic!("Ignore::add_parents called on non-root matcher");
        }
        let Ok(canon) = path.as_ref().canonicalize() else {
            return (self.clone(), None);
        };
        let absolute_base = Arc::new(canon);
        let mut parents = vec![];
        let mut cur = &**absolute_base;
        while let Some(parent) = cur.parent() {
            parents.push(parent);
            cur = parent;
        }
        let mut errs = PartialErrorBuilder::default();
        let mut ig = self.clone();
        for parent in parents.into_iter().rev() {
            let mut compiled = self.inner.compiled.write().unwrap();
            if let Some(prebuilt) =
                compiled.get(parent.as_os_str()).and_then(Weak::upgrade)
            {
                ig = Ignore {
                    inner: prebuilt,
                    absolute_base: Some(absolute_base.clone()),
                };
                continue;
            }
            let (mut igtmp, err) = ig.add_child_path(parent);
            errs.maybe_push(err);
            igtmp.is_absolute_parent = true;
            igtmp.walk_root_dir = None;
            igtmp.has_git &= self.inner.opts.git_ignore;
            igtmp.is_git_boundary &= self.inner.opts.git_ignore;
            igtmp.any_git = ig.inner.any_git || igtmp.has_git;
            igtmp.has_absolute_parent_rules |=
                !igtmp.custom_ignore_matcher.is_empty()
                    || !igtmp.ignore_matcher.is_empty()
                    || !igtmp.git_ignore_matcher.is_empty()
                    || !igtmp.git_exclude_matcher.is_empty();
            let ig_arc = Arc::new(igtmp);
            ig = Ignore {
                inner: ig_arc.clone(),
                absolute_base: Some(absolute_base.clone()),
            };
            compiled.insert(
                parent.as_os_str().to_os_string(),
                Arc::downgrade(&ig_arc),
            );
        }
        (ig, errs.into_error_option())
    }

    #[inline]
    fn can_reuse_parent(&self, ig: &IgnoreInner) -> bool {
        !self.inner.is_absolute_parent
            && !self.inner.opts.follow_links
            && !ig.has_git
            && !ig.is_git_boundary
            && ig.custom_ignore_matcher.is_empty()
            && ig.ignore_matcher.is_empty()
            && ig.git_ignore_matcher.is_empty()
            && ig.git_exclude_matcher.is_empty()
            && Arc::ptr_eq(
                &ig.git_global_matcher,
                &self.inner.git_global_matcher,
            )
    }

    pub(crate) fn add_child<P: AsRef<Path>>(
        &self,
        dir: P,
    ) -> (Ignore, Option<Error>) {
        let (ig, err) = self.add_child_path(dir.as_ref());
        if self.can_reuse_parent(&ig) {
            return (self.clone(), err);
        }
        (
            Ignore {
                inner: Arc::new(ig),
                absolute_base: self.absolute_base.clone(),
            },
            err,
        )
    }

    pub(crate) fn add_child_with_entries<P: AsRef<Path>>(
        &self,
        dir: P,
        entries: &[fs::DirEntry],
    ) -> (Ignore, Option<Error>) {
        let dir = dir.as_ref();
        let files = self.collect_ignore_files(entries);
        if !self.inner.is_absolute_parent
            && !self.inner.opts.follow_links
            && !files.any_found()
        {
            if gitignore::is_ignore_observer_active() {
                self.record_observed_missing_ignore_files(dir, &files);
            }
            return (self.clone(), None);
        }
        let (ig, err) =
            self.add_child_path_with_found_ignore_files(dir, Some(&files));
        if self.can_reuse_parent(&ig) {
            return (self.clone(), err);
        }
        (
            Ignore {
                inner: Arc::new(ig),
                absolute_base: self.absolute_base.clone(),
            },
            err,
        )
    }

    fn add_child_path(&self, dir: &Path) -> (IgnoreInner, Option<Error>) {
        self.add_child_path_with_found_ignore_files(dir, None)
    }

    fn collect_ignore_files(
        &self,
        entries: &[fs::DirEntry],
    ) -> IgnoreFilesFound {
        let custom_names = &self.inner.custom_ignore_filenames;
        let mut files = IgnoreFilesFound {
            has_ignore: false,
            has_git_ignore: false,
            has_git_dir: false,
            has_jj_dir: false,
            custom_bits: 0,
            custom_extra: if custom_names.len() > 64 {
                vec![false; custom_names.len() - 64]
            } else {
                Vec::new()
            },
        };
        for entry in entries {
            let name = entry.file_name();
            if name == OsStr::new(".ignore") {
                files.has_ignore = true;
            } else if name == OsStr::new(".gitignore") {
                files.has_git_ignore = true;
            } else if name == OsStr::new(".git") {
                files.has_git_dir = true;
            } else if name == OsStr::new(".jj") {
                files.has_jj_dir = true;
            }
            for (i, custom) in custom_names.iter().enumerate() {
                if name == custom.as_os_str() {
                    files.set_custom(i);
                }
            }
        }
        files
    }

    #[cold]
    fn record_observed_missing_ignore_files(
        &self,
        dir: &Path,
        m: &IgnoreFilesFound,
    ) {
        if self.inner.opts.ignore && !m.has_ignore {
            gitignore::record_observed_ignore_file(&dir.join(".ignore"), None);
        }
        if self.inner.opts.git_ignore && !m.has_git_ignore {
            gitignore::record_observed_ignore_file(
                &dir.join(".gitignore"),
                None,
            );
        }
        for (i, name) in self.inner.custom_ignore_filenames.iter().enumerate()
        {
            if !m.has_custom(i) {
                gitignore::record_observed_ignore_file(&dir.join(name), None);
            }
        }
    }

    fn add_child_path_with_found_ignore_files(
        &self,
        dir: &Path,
        ignore_files_list: Option<&IgnoreFilesFound>,
    ) -> (IgnoreInner, Option<Error>) {
        let check_vcs_dir = self.inner.opts.require_git
            && (self.inner.opts.git_ignore
                || self.inner.opts.git_exclude
                || self.inner.opts.git_global);
        let need_git_probe = check_vcs_dir
            || self.inner.opts.git_exclude
            || self.inner.opts.git_global;
        let git_info = (need_git_probe
            && ignore_files_list.is_none_or(|i| i.has_git_dir))
        .then(|| inspect_trusted_dot_git(dir))
        .flatten();
        let has_jj = check_vcs_dir
            && ignore_files_list.is_none_or(|i| i.has_jj_dir)
            && trusted_dot_jj(dir);
        if gitignore::is_ignore_observer_active()
            && let Some(m) = ignore_files_list
        {
            self.record_observed_missing_ignore_files(dir, m);
        }

        let mut errs = PartialErrorBuilder::default();
        let ci = self.inner.opts.ignore_case_insensitive;
        let custom_ig_matcher =
            if self.inner.custom_ignore_filenames.is_empty() {
                Gitignore::empty()
            } else {
                let names: Vec<&OsString> = match ignore_files_list {
                    None => {
                        self.inner.custom_ignore_filenames.iter().collect()
                    }
                    Some(m) => self
                        .inner
                        .custom_ignore_filenames
                        .iter()
                        .enumerate()
                        .filter_map(|(i, n)| m.has_custom(i).then_some(n))
                        .collect(),
                };
                if names.is_empty() {
                    Gitignore::empty()
                } else {
                    let (m, err) = create_gitignore(dir, dir, &names, ci);
                    errs.maybe_push(err);
                    m
                }
            };
        let ig_matcher = if self.inner.opts.ignore
            && ignore_files_list.is_none_or(|i| i.has_ignore)
        {
            let (m, err) = create_gitignore(dir, dir, &[".ignore"], ci);
            errs.maybe_push(err);
            m
        } else {
            Gitignore::empty()
        };
        let gi_matcher = if self.inner.opts.git_ignore
            && ignore_files_list.is_none_or(|i| i.has_git_ignore)
        {
            let (m, err) = create_gitignore(dir, dir, &[".gitignore"], ci);
            errs.maybe_push(err);
            m
        } else {
            Gitignore::empty()
        };

        let resolved_git_dirs = if let Some(info) = git_info {
            match resolve_git_dirs(dir, info) {
                Ok(gds) => Some(gds),
                Err(err) => {
                    errs.maybe_push(err);
                    None
                }
            }
        } else {
            None
        };
        let valid_git = git_info
            .is_some_and(|g| !g.is_symlink && g.ft.is_dir())
            || resolved_git_dirs.is_some();
        let is_empty_mock_git =
            !valid_git && git_info.is_some_and(|g| g.is_empty_file);
        let ancestor_in_repo = check_vcs_dir
            && is_empty_mock_git
            && (self.inner.any_git
                || gitignore::has_enclosing_git_repo_above(dir));
        let is_git_boundary = check_vcs_dir
            && (valid_git
                || has_jj
                || (is_empty_mock_git && !ancestor_in_repo));
        let has_git = is_git_boundary || (check_vcs_dir && is_empty_mock_git);

        let gi_exclude_matcher =
            match (&resolved_git_dirs, self.inner.opts.git_exclude) {
                (Some((common_git_dir, _)), true) => {
                    let (m, err) = create_gitignore(
                        dir,
                        common_git_dir,
                        &["info/exclude"],
                        ci,
                    );
                    let err = if common_git_dir != &dir.join(".git") {
                        err.map(gitignore::redact_external_ignore_error)
                    } else {
                        err
                    };
                    errs.maybe_push(err);
                    m
                }
                _ => Gitignore::empty(),
            };
        let repo_global_matcher =
            if let (true, true, Some((_, final_git_dir)), Some(cwd)) = (
                self.inner.opts.git_global,
                self.inner.git_global_has_include_if
                    || gitignore::is_ignore_observer_active(),
                &resolved_git_dirs,
                &self.inner.global_gitignores_relative_to,
            ) {
                global_matcher_for_repo(cwd, final_git_dir, dir, ci)
            } else {
                self.inner.git_global_matcher.clone()
            };

        let dir_arc = Arc::new(dir.to_path_buf());
        let walk_root_dir = if self.inner.is_absolute_parent {
            Some(dir_arc.clone())
        } else {
            self.inner.walk_root_dir.clone()
        };
        let ig = IgnoreInner {
            compiled: self.inner.compiled.clone(),
            dir: dir_arc,
            walk_root_dir,
            overrides: self.inner.overrides.clone(),
            types: self.inner.types.clone(),
            parent: Some(self.inner.clone()),
            is_absolute_parent: false,
            has_absolute_parent_rules: self.inner.has_absolute_parent_rules,
            global_gitignores_relative_to: self
                .inner
                .global_gitignores_relative_to
                .clone(),
            explicit_ignores: self.inner.explicit_ignores.clone(),
            custom_ignore_filenames: self
                .inner
                .custom_ignore_filenames
                .clone(),
            custom_ignore_matcher: custom_ig_matcher,
            ignore_matcher: ig_matcher,
            git_global_matcher: repo_global_matcher,
            git_global_has_include_if: self.inner.git_global_has_include_if,
            git_ignore_matcher: gi_matcher,
            git_exclude_matcher: gi_exclude_matcher,
            has_git,
            any_git: self.inner.any_git || has_git,
            is_git_boundary,
            opts: self.inner.opts,
        };
        (ig, errs.into_error_option())
    }

    fn has_any_ignore_rules(&self) -> bool {
        let opts = self.inner.opts;
        opts.ignore
            || opts.git_global
            || opts.git_ignore
            || opts.git_exclude
            || !self.inner.custom_ignore_filenames.is_empty()
            || !self.inner.explicit_ignores.is_empty()
    }

    pub(crate) fn matched_dir_entry<'a>(
        &'a self,
        dent: &DirEntry,
    ) -> Match<IgnoreMatch<'a>> {
        let m = self.matched(dent.path(), dent.is_dir());
        if m.is_none() && self.inner.opts.hidden && is_hidden_entry(dent) {
            return Match::Ignore(IgnoreMatch::hidden());
        }
        m
    }

    pub(crate) fn matched<'a, P: AsRef<Path>>(
        &'a self,
        path: P,
        is_dir: bool,
    ) -> Match<IgnoreMatch<'a>> {
        let mut path = path.as_ref();
        if let Some(p) = strip_prefix("./", path) {
            path = p;
        }
        if !self.inner.overrides.is_empty() {
            let mat = self
                .inner
                .overrides
                .matched(path, is_dir)
                .map(IgnoreMatch::overrides);
            if !mat.is_none() {
                return mat;
            }
        }
        let mut whitelisted = Match::None;
        if self.has_any_ignore_rules() {
            let mat = self.matched_ignore(path, is_dir);
            if mat.is_ignore() {
                return mat;
            } else if mat.is_whitelist() {
                whitelisted = mat;
            }
        }
        if !self.inner.types.is_empty() {
            let mat =
                self.inner.types.matched(path, is_dir).map(IgnoreMatch::types);
            if mat.is_ignore() {
                return mat;
            } else if mat.is_whitelist() {
                whitelisted = mat;
            }
        }
        whitelisted
    }

    pub(crate) fn matched_ignore<'a>(
        &'a self,
        path: &Path,
        is_dir: bool,
    ) -> Match<IgnoreMatch<'a>> {
        let (mut m_custom_ignore, mut m_ignore, mut m_gi, mut m_gi_exclude) =
            (Match::None, Match::None, Match::None, Match::None);
        let any_git = self.inner.any_git;
        let has_custom = !self.inner.custom_ignore_filenames.is_empty();
        let has_ignore = self.inner.opts.ignore;
        let mut saw_git = false;
        let mut eval_node = |ig: &'a IgnoreInner, cand: &Path| -> bool {
            if has_custom && m_custom_ignore.is_none() {
                m_custom_ignore = ig
                    .custom_ignore_matcher
                    .matched(cand, is_dir)
                    .map(IgnoreMatch::gitignore);
                if !m_custom_ignore.is_none() {
                    return true;
                }
            }
            if has_ignore && m_ignore.is_none() {
                m_ignore = ig
                    .ignore_matcher
                    .matched(cand, is_dir)
                    .map(IgnoreMatch::gitignore);
                if !has_custom && !m_ignore.is_none() {
                    return true;
                }
            }
            if any_git && !saw_git {
                if m_gi.is_none() {
                    m_gi = ig
                        .git_ignore_matcher
                        .matched(cand, is_dir)
                        .map(IgnoreMatch::gitignore);
                    if !has_custom && !has_ignore && !m_gi.is_none() {
                        return true;
                    }
                }
                if m_gi.is_none() && m_gi_exclude.is_none() {
                    m_gi_exclude = ig
                        .git_exclude_matcher
                        .matched(cand, is_dir)
                        .map(IgnoreMatch::gitignore);
                }
            }
            saw_git |= ig.is_git_boundary;
            saw_git
                && (!has_custom || !m_custom_ignore.is_none())
                && (!has_ignore || !m_ignore.is_none())
        };

        let mut cur = Some(&*self.inner);
        let mut done = false;
        while let Some(ig) = cur {
            if ig.is_absolute_parent {
                break;
            }
            if eval_node(ig, path) {
                done = true;
                break;
            }
            cur = ig.parent.as_deref();
        }
        if !done
            && self.inner.opts.parents
            && self.inner.has_absolute_parent_rules
            && cur.is_some()
            && let Some(abs_parent_path) = self.absolute_base()
        {
            let rel = self
                .inner
                .walk_root_dir
                .as_deref()
                .map(PathBuf::as_path)
                .map_or(path, |root_dir| {
                    if root_dir == Path::new(".") {
                        return path;
                    }
                    let without_dot_slash = strip_if_is_prefix("./", root_dir);
                    let relative_base =
                        strip_if_is_prefix(without_dot_slash, path);
                    strip_if_is_prefix("/", relative_base)
                });
            let rewritten = abs_parent_path.join(rel);
            while let Some(ig) = cur {
                if eval_node(ig, &rewritten) {
                    break;
                }
                cur = ig.parent.as_deref();
            }
        }
        let local = m_custom_ignore.or(m_ignore).or(m_gi).or(m_gi_exclude);
        if !local.is_none() {
            return local;
        }
        if any_git {
            let m_global = self
                .inner
                .git_global_matcher
                .matched(path, is_dir)
                .map(IgnoreMatch::gitignore);
            if !m_global.is_none() {
                return m_global;
            }
        }
        for gi in self.inner.explicit_ignores.iter().rev() {
            let m = gi.matched(path, is_dir).map(IgnoreMatch::gitignore);
            if !m.is_none() {
                return m;
            }
        }
        Match::None
    }

    pub(crate) fn parents(&self) -> Parents<'_> {
        Parents(Some(IgnoreRef { inner: &self.inner }))
    }

    fn absolute_base(&self) -> Option<&Path> {
        self.absolute_base.as_deref().map(PathBuf::as_path)
    }
}

#[derive(Debug)]
struct IgnoreFilesFound {
    has_ignore: bool,
    has_git_ignore: bool,
    has_git_dir: bool,
    has_jj_dir: bool,
    custom_bits: u64,
    custom_extra: Vec<bool>,
}

impl IgnoreFilesFound {
    #[inline]
    fn set_custom(&mut self, idx: usize) {
        if idx < 64 {
            self.custom_bits |= 1u64 << idx;
        } else {
            self.custom_extra[idx - 64] = true;
        }
    }

    #[inline]
    fn has_custom(&self, idx: usize) -> bool {
        if idx < 64 {
            (self.custom_bits & (1u64 << idx)) != 0
        } else {
            self.custom_extra[idx - 64]
        }
    }

    #[inline]
    fn any_found(&self) -> bool {
        self.has_ignore
            || self.has_git_ignore
            || self.has_git_dir
            || self.has_jj_dir
            || self.custom_bits != 0
            || self.custom_extra.iter().any(|&b| b)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct IgnoreRef<'a> {
    inner: &'a IgnoreInner,
}

impl IgnoreRef<'_> {
    pub(crate) fn path(&self) -> &Path {
        &self.inner.dir
    }

    pub(crate) fn is_root(&self) -> bool {
        self.inner.parent.is_none()
    }
}

pub(crate) struct Parents<'a>(Option<IgnoreRef<'a>>);

impl<'a> Iterator for Parents<'a> {
    type Item = IgnoreRef<'a>;

    fn next(&mut self) -> Option<IgnoreRef<'a>> {
        let ig = self.0.take()?;
        self.0 = ig.inner.parent.as_deref().map(|inner| IgnoreRef { inner });
        Some(ig)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct IgnoreBuilder {
    dir: PathBuf,
    overrides: Arc<Override>,
    types: Arc<Types>,
    explicit_ignores: Vec<Gitignore>,
    custom_ignore_filenames: Vec<OsString>,
    global_gitignores_relative_to: Option<PathBuf>,
    opts: IgnoreOptions,
}

impl IgnoreBuilder {
    pub(crate) fn new() -> IgnoreBuilder {
        IgnoreBuilder {
            dir: Path::new("").to_path_buf(),
            overrides: Arc::new(Override::empty()),
            types: Arc::new(Types::empty()),
            explicit_ignores: vec![],
            custom_ignore_filenames: vec![],
            global_gitignores_relative_to: None,
            opts: IgnoreOptions {
                hidden: true,
                ignore: true,
                parents: true,
                git_global: true,
                git_ignore: true,
                git_exclude: true,
                ignore_case_insensitive: false,
                require_git: true,
                follow_links: false,
            },
        }
    }

    pub(crate) fn build(&self) -> Ignore {
        self.build_with_cwd(None)
    }

    pub(crate) fn build_with_cwd(&self, cwd: Option<PathBuf>) -> Ignore {
        let global_gitignores_relative_to =
            cwd.or_else(|| self.global_gitignores_relative_to.clone());
        let (git_global_matcher, git_global_has_include_if) =
            if !self.opts.git_global {
                (Gitignore::empty(), false)
            } else if let Some(ref cwd) = global_gitignores_relative_to {
                let mut builder = GitignoreBuilder::new(cwd);
                builder
                    .case_insensitive(self.opts.ignore_case_insensitive)
                    .unwrap();
                let (gi, has_if, err) =
                    builder.build_global_with_include_if(None, None);
                if let Some(err) = err {
                    log::debug!("{}", err);
                }
                (gi, has_if)
            } else {
                log::debug!(
                    "ignoring global gitignore file because CWD is not known"
                );
                (Gitignore::empty(), false)
            };

        Ignore {
            inner: Arc::new(IgnoreInner {
                compiled: Arc::new(RwLock::new(HashMap::new())),
                dir: Arc::new(self.dir.clone()),
                walk_root_dir: None,
                overrides: self.overrides.clone(),
                types: self.types.clone(),
                parent: None,
                is_absolute_parent: true,
                has_absolute_parent_rules: false,
                global_gitignores_relative_to,
                explicit_ignores: Arc::new(self.explicit_ignores.clone()),
                custom_ignore_filenames: Arc::new(
                    self.custom_ignore_filenames.clone(),
                ),
                custom_ignore_matcher: Gitignore::empty(),
                ignore_matcher: Gitignore::empty(),
                git_global_matcher: Arc::new(git_global_matcher),
                git_global_has_include_if,
                git_ignore_matcher: Gitignore::empty(),
                git_exclude_matcher: Gitignore::empty(),
                has_git: false,
                any_git: !self.opts.require_git,
                is_git_boundary: false,
                opts: self.opts,
            }),
            absolute_base: None,
        }
    }

    pub(crate) fn current_dir(
        &mut self,
        cwd: impl Into<PathBuf>,
    ) -> &mut IgnoreBuilder {
        self.global_gitignores_relative_to = Some(cwd.into());
        self
    }

    pub(crate) fn overrides(
        &mut self,
        overrides: Override,
    ) -> &mut IgnoreBuilder {
        self.overrides = Arc::new(overrides);
        self
    }

    pub(crate) fn types(&mut self, types: Types) -> &mut IgnoreBuilder {
        self.types = Arc::new(types);
        self
    }

    pub(crate) fn add_ignore(&mut self, ig: Gitignore) -> &mut IgnoreBuilder {
        self.explicit_ignores.push(ig);
        self
    }

    pub(crate) fn add_custom_ignore_filename<S: AsRef<OsStr>>(
        &mut self,
        file_name: S,
    ) -> &mut IgnoreBuilder {
        self.custom_ignore_filenames.push(file_name.as_ref().to_os_string());
        self
    }

    pub(crate) fn hidden(&mut self, yes: bool) -> &mut IgnoreBuilder {
        self.opts.hidden = yes;
        self
    }

    pub(crate) fn ignore(&mut self, yes: bool) -> &mut IgnoreBuilder {
        self.opts.ignore = yes;
        self
    }

    pub(crate) fn parents(&mut self, yes: bool) -> &mut IgnoreBuilder {
        self.opts.parents = yes;
        self
    }

    pub(crate) fn follow_links(&mut self, yes: bool) -> &mut IgnoreBuilder {
        self.opts.follow_links = yes;
        self
    }

    pub(crate) fn git_global(&mut self, yes: bool) -> &mut IgnoreBuilder {
        self.opts.git_global = yes;
        self
    }

    pub(crate) fn git_ignore(&mut self, yes: bool) -> &mut IgnoreBuilder {
        self.opts.git_ignore = yes;
        self
    }

    pub(crate) fn git_exclude(&mut self, yes: bool) -> &mut IgnoreBuilder {
        self.opts.git_exclude = yes;
        self
    }

    pub(crate) fn require_git(&mut self, yes: bool) -> &mut IgnoreBuilder {
        self.opts.require_git = yes;
        self
    }

    pub(crate) fn ignore_case_insensitive(
        &mut self,
        yes: bool,
    ) -> &mut IgnoreBuilder {
        self.opts.ignore_case_insensitive = yes;
        self
    }
}

pub(crate) fn create_gitignore<T: AsRef<OsStr>>(
    dir: &Path,
    dir_for_ignorefile: &Path,
    names: &[T],
    case_insensitive: bool,
) -> (Gitignore, Option<Error>) {
    let mut builder = GitignoreBuilder::new(dir);
    let mut errs = PartialErrorBuilder::default();
    builder.case_insensitive(case_insensitive).unwrap();
    for name in names {
        let gipath = dir_for_ignorefile.join(name.as_ref());
        if cfg!(windows) || gipath.exists() {
            errs.maybe_push_ignore_io(builder.add(gipath));
        } else if gitignore::is_ignore_observer_active() {
            gitignore::record_observed_ignore_file(&gipath, None);
        }
    }
    let gi = match builder.build() {
        Ok(gi) => gi,
        Err(err) => {
            errs.push(err);
            GitignoreBuilder::new(dir).build().unwrap()
        }
    };
    (gi, errs.into_error_option())
}

/// Builds the global gitignore matcher for one repository, memoized per
/// process. Entries are keyed by everything that selects the config files and
/// revalidated against the metadata of every file the build read, so edits
/// (or newly created configs) are picked up by long-lived walkers.
fn global_matcher_for_repo(
    cwd: &Path,
    git_dir: &Path,
    dir: &Path,
    ci: bool,
) -> Arc<Gitignore> {
    type Key = (PathBuf, PathBuf, PathBuf, bool, [Option<OsString>; 6]);
    type Stamp = Option<(u64, Option<std::time::SystemTime>)>;
    type Entry = (Arc<Gitignore>, Vec<(PathBuf, Stamp)>);
    static CACHE: OnceLock<Mutex<HashMap<Key, Entry>>> = OnceLock::new();
    const MAX_ENTRIES: usize = 256;
    let stamp = |p: &Path| -> Stamp {
        fs::metadata(p).ok().map(|md| (md.len(), md.modified().ok()))
    };

    let build = || {
        let mut builder = GitignoreBuilder::new(cwd);
        builder.case_insensitive(ci).unwrap();
        let (gi, inputs, err) =
            builder.build_global_tracked(Some(git_dir), Some(dir));
        if let Some(err) = err {
            log::debug!("{}", err);
        }
        (Arc::new(gi), inputs)
    };
    if gitignore::is_ignore_observer_active() {
        return build().0;
    }
    let env = [
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_NOSYSTEM",
        "XDG_CONFIG_HOME",
        "HOME",
        "PWD",
    ]
    .map(std::env::var_os);
    let key =
        (cwd.to_path_buf(), git_dir.to_path_buf(), dir.to_path_buf(), ci, env);
    let cache = CACHE.get_or_init(Default::default);
    if let Some((gi, stamps)) = cache.lock().unwrap().get(&key)
        && stamps.iter().all(|(p, s)| stamp(p) == *s)
    {
        return gi.clone();
    }
    let (gi, inputs) = build();
    let stamps = inputs
        .into_iter()
        .map(|p| {
            let s = stamp(&p);
            (p, s)
        })
        .collect();
    let mut cache = cache.lock().unwrap();
    if cache.len() >= MAX_ENTRIES {
        cache.clear();
    }
    cache.insert(key, (gi.clone(), stamps));
    gi
}

#[derive(Clone, Copy)]
struct DotGitInfo {
    ft: FileType,
    is_symlink: bool,
    is_empty_file: bool,
}

#[cfg(unix)]
fn inspect_trusted_vcs_marker(
    dir: &Path,
    marker_name: &str,
) -> Option<DotGitInfo> {
    use std::os::unix::fs::MetadataExt;

    let marker = dir.join(marker_name);
    let lmd = fs::symlink_metadata(&marker).ok()?;
    let dir_md = fs::metadata(dir).ok()?;
    let dir_sticky_or_ww = (dir_md.mode() & 0o1002) != 0;
    let euid = unsafe { libc::geteuid() };
    let uid_trusted = |uid: u32| -> bool {
        uid == euid || uid == 0 || (!dir_sticky_or_ww && uid == dir_md.uid())
    };
    if !uid_trusted(lmd.uid()) {
        return None;
    }
    if lmd.file_type().is_symlink() {
        let tmd = fs::metadata(&marker).ok()?;
        if !uid_trusted(tmd.uid()) || !(tmd.is_dir() || tmd.is_file()) {
            return None;
        }
        return Some(DotGitInfo {
            ft: tmd.file_type(),
            is_symlink: true,
            is_empty_file: false,
        });
    }
    if !(lmd.is_dir() || lmd.is_file()) {
        return None;
    }
    Some(DotGitInfo {
        ft: lmd.file_type(),
        is_symlink: false,
        is_empty_file: lmd.is_file() && lmd.len() == 0,
    })
}

#[cfg(not(unix))]
fn inspect_trusted_vcs_marker(
    dir: &Path,
    marker_name: &str,
) -> Option<DotGitInfo> {
    let marker = dir.join(marker_name);
    if cfg!(windows) && gitignore::is_windows_device_or_pipe_path(&marker) {
        return None;
    }
    let lmd = fs::symlink_metadata(&marker).ok()?;
    let is_symlink = lmd.file_type().is_symlink();
    let md = if is_symlink { fs::metadata(&marker).ok()? } else { lmd };
    if !(md.is_dir() || md.is_file()) {
        return None;
    }
    Some(DotGitInfo {
        ft: md.file_type(),
        is_symlink,
        is_empty_file: !is_symlink && md.is_file() && md.len() == 0,
    })
}

#[inline]
fn inspect_trusted_dot_git(dir: &Path) -> Option<DotGitInfo> {
    inspect_trusted_vcs_marker(dir, ".git")
}

#[cfg(unix)]
fn trusted_dot_jj(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let Some(info) = inspect_trusted_vcs_marker(dir, ".jj") else {
        return false;
    };
    if !info.ft.is_dir() {
        return false;
    }
    if !info.is_symlink {
        return true;
    }
    let dot_jj = dir.join(".jj");
    let euid = unsafe { libc::geteuid() };
    if !fs::symlink_metadata(&dot_jj).is_ok_and(|m| m.uid() == euid) {
        return false;
    }
    let (Ok(canon_jj), Ok(dir_canon)) =
        (dot_jj.canonicalize(), dir.canonicalize())
    else {
        return false;
    };
    if !gitignore::is_trusted_dir(&canon_jj, false) {
        return false;
    }
    let is_real_dir =
        |p: PathBuf| fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    let has_valid_jj_layout = is_real_dir(canon_jj.join("working_copy"))
        || (is_real_dir(canon_jj.join("repo"))
            && is_real_dir(canon_jj.join("repo").join("store")));
    has_valid_jj_layout
        && !(canon_jj.file_name() == Some(OsStr::new(".jj"))
            && canon_jj.parent() != Some(dir_canon.as_path()))
        && !gitignore::has_enclosing_git_repo_above(&dir_canon)
}

#[cfg(not(unix))]
fn trusted_dot_jj(dir: &Path) -> bool {
    inspect_trusted_vcs_marker(dir, ".jj").is_some_and(|i| i.ft.is_dir())
}

#[doc(hidden)]
pub fn resolve_verified_git_dirs(dir: &Path) -> Option<(PathBuf, PathBuf)> {
    resolve_git_dirs(dir, inspect_trusted_dot_git(dir)?).ok()
}

fn verify_submodule_gitdir(dir: &Path, real_git_dir: &Path) -> bool {
    if !gitignore::is_trusted_dir(real_git_dir, true)
        || !gitignore::has_valid_git_head(real_git_dir)
    {
        return false;
    }
    let (Ok(dir_canon), Ok(rg_canon)) =
        (dir.canonicalize(), real_git_dir.canonicalize())
    else {
        return false;
    };
    if rg_canon.starts_with(&dir_canon) {
        return false;
    }
    for anc in dir_canon.ancestors().skip(1) {
        let Some(anc_info) = inspect_trusted_dot_git(anc) else { continue };
        let anc_common = if !anc_info.is_symlink && anc_info.ft.is_dir() {
            Some(anc.join(".git"))
        } else {
            resolve_git_dirs(anc, anc_info)
                .ok()
                .map(|(common_gd, _)| common_gd)
        };
        let Some(common_gd) = anc_common else { continue };
        let mod_root = common_gd.join("modules");
        if fs::symlink_metadata(&mod_root).is_ok_and(|m| m.is_dir())
            && mod_root
                .canonicalize()
                .is_ok_and(|mr_canon| rg_canon.starts_with(&mr_canon))
        {
            return true;
        }
    }
    false
}

fn resolve_git_dirs(
    dir: &Path,
    info: DotGitInfo,
) -> Result<(PathBuf, PathBuf), Option<Error>> {
    let git_dir = dir.join(".git");
    if !info.ft.is_file() {
        if !info.ft.is_dir() {
            return Err(None);
        }
        if !info.is_symlink {
            return Ok((git_dir.clone(), git_dir));
        }
        let (Ok(canon_gd), Ok(dir_canon)) =
            (git_dir.canonicalize(), dir.canonicalize())
        else {
            return Err(None);
        };
        #[cfg(unix)]
        if !gitignore::is_trusted_dir(&canon_gd, false) {
            return Err(None);
        }
        if !gitignore::has_valid_git_head(&canon_gd)
            || (canon_gd.file_name() == Some(OsStr::new(".git"))
                && canon_gd.parent() != Some(dir_canon.as_path()))
        {
            return Err(None);
        }
        if gitignore::has_enclosing_git_repo_above(&dir_canon)
            && !verify_submodule_gitdir(dir, &canon_gd)
        {
            return Err(None);
        }
        return Ok((canon_gd.clone(), canon_gd));
    }

    let git_file_target = if info.is_symlink {
        git_dir
            .canonicalize()
            .map_err(|err| Some(Error::Io(err).with_path(&git_dir)))?
    } else {
        git_dir.clone()
    };
    let dot_git_raw = gitignore::read_bounded_git_meta(&git_file_target)
        .map_err(|err| Some(Error::Io(err).with_path(&git_dir)))?;
    let Some(gd_trimmed) = gitignore::parse_dot_git_gitdir(&dot_git_raw)
    else {
        return Err(None);
    };
    let gd_raw = Path::new(gd_trimmed);
    let real_git_dir = if gd_raw.is_absolute() {
        gd_raw.to_path_buf()
    } else {
        let rel_to_dir = dir.join(gd_raw);
        if rel_to_dir.is_dir() { rel_to_dir } else { gd_raw.to_path_buf() }
    };

    match gitignore::verify_linked_worktree_dirs(&real_git_dir, Some(dir)) {
        Ok(dirs) => Ok(dirs),
        Err(true) if verify_submodule_gitdir(dir, &real_git_dir) => {
            Ok((real_git_dir.clone(), real_git_dir))
        }
        Err(_) => Err(None),
    }
}

fn strip_if_is_prefix<'a, P: AsRef<Path> + ?Sized>(
    prefix: &'a P,
    path: &'a Path,
) -> &'a Path {
    strip_prefix(prefix, path).unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use std::{io::Write, path::Path, sync::Arc};

    use crate::{
        Error, dir::IgnoreBuilder, gitignore::Gitignore, tests::TempDir,
    };

    fn wfile<P: AsRef<Path>>(path: P, contents: &str) {
        let mut file = std::fs::File::create(path).unwrap();
        file.write_all(contents.as_bytes()).unwrap();
    }

    fn mkdirp<P: AsRef<Path>>(path: P) {
        std::fs::create_dir_all(path).unwrap();
    }

    fn partial(err: Error) -> Vec<Error> {
        match err {
            Error::Partial(errs) => errs,
            _ => panic!("expected partial error but got {:?}", err),
        }
    }

    fn tmpdir() -> TempDir {
        TempDir::new().unwrap()
    }

    #[test]
    fn explicit_ignore() {
        let td = tmpdir();
        wfile(td.path().join("not-an-ignore"), "foo\n!bar");

        let (gi, err) = Gitignore::new(td.path().join("not-an-ignore"));
        assert!(err.is_none());
        let (ig, err) =
            IgnoreBuilder::new().add_ignore(gi).build().add_child(td.path());
        assert!(err.is_none());
        assert!(ig.matched("foo", false).is_ignore());
        assert!(ig.matched("bar", false).is_whitelist());
        assert!(ig.matched("baz", false).is_none());
    }

    #[test]
    fn git_exclude() {
        let td = tmpdir();
        mkdirp(td.path().join(".git/info"));
        wfile(td.path().join(".git/info/exclude"), "foo\n!bar");

        let (ig, err) = IgnoreBuilder::new().build().add_child(td.path());
        assert!(err.is_none());
        assert!(ig.matched("foo", false).is_ignore());
        assert!(ig.matched("bar", false).is_whitelist());
        assert!(ig.matched("baz", false).is_none());
    }

    #[test]
    fn gitignore() {
        let td = tmpdir();
        mkdirp(td.path().join(".git"));
        wfile(td.path().join(".gitignore"), "foo\n!bar");

        let (ig, err) = IgnoreBuilder::new().build().add_child(td.path());
        assert!(err.is_none());
        assert!(ig.matched("foo", false).is_ignore());
        assert!(ig.matched("bar", false).is_whitelist());
        assert!(ig.matched("baz", false).is_none());
    }

    #[test]
    fn gitignore_with_jj() {
        let td = tmpdir();
        mkdirp(td.path().join(".jj"));
        wfile(td.path().join(".gitignore"), "foo\n!bar");

        let (ig, err) = IgnoreBuilder::new().build().add_child(td.path());
        assert!(err.is_none());
        assert!(ig.matched("foo", false).is_ignore());
        assert!(ig.matched("bar", false).is_whitelist());
        assert!(ig.matched("baz", false).is_none());
    }

    #[test]
    fn gitignore_no_git() {
        let td = tmpdir();
        wfile(td.path().join(".gitignore"), "foo\n!bar");

        let (ig, err) = IgnoreBuilder::new().build().add_child(td.path());
        assert!(err.is_none());
        assert!(ig.matched("foo", false).is_none());
        assert!(ig.matched("bar", false).is_none());
        assert!(ig.matched("baz", false).is_none());
    }

    #[test]
    fn gitignore_allowed_no_git() {
        let td = tmpdir();
        wfile(td.path().join(".gitignore"), "foo\n!bar");

        let (ig, err) = IgnoreBuilder::new()
            .require_git(false)
            .build()
            .add_child(td.path());
        assert!(err.is_none());
        assert!(ig.matched("foo", false).is_ignore());
        assert!(ig.matched("bar", false).is_whitelist());
        assert!(ig.matched("baz", false).is_none());
    }

    #[test]
    fn ignore() {
        let td = tmpdir();
        wfile(td.path().join(".ignore"), "foo\n!bar");

        let (ig, err) = IgnoreBuilder::new().build().add_child(td.path());
        assert!(err.is_none());
        assert!(ig.matched("foo", false).is_ignore());
        assert!(ig.matched("bar", false).is_whitelist());
        assert!(ig.matched("baz", false).is_none());
    }

    #[test]
    fn custom_ignore() {
        let td = tmpdir();
        let custom_ignore = ".customignore";
        wfile(td.path().join(custom_ignore), "foo\n!bar");

        let (ig, err) = IgnoreBuilder::new()
            .add_custom_ignore_filename(custom_ignore)
            .build()
            .add_child(td.path());
        assert!(err.is_none());
        assert!(ig.matched("foo", false).is_ignore());
        assert!(ig.matched("bar", false).is_whitelist());
        assert!(ig.matched("baz", false).is_none());
    }

    #[test]
    fn custom_ignore_over_ignore() {
        let td = tmpdir();
        let custom_ignore = ".customignore";
        wfile(td.path().join(".ignore"), "foo");
        wfile(td.path().join(custom_ignore), "!foo");

        let (ig, err) = IgnoreBuilder::new()
            .add_custom_ignore_filename(custom_ignore)
            .build()
            .add_child(td.path());
        assert!(err.is_none());
        assert!(ig.matched("foo", false).is_whitelist());
    }

    #[test]
    fn custom_ignore_precedence() {
        let td = tmpdir();
        let custom_ignore1 = ".customignore1";
        let custom_ignore2 = ".customignore2";
        wfile(td.path().join(custom_ignore1), "foo");
        wfile(td.path().join(custom_ignore2), "!foo");

        let (ig, err) = IgnoreBuilder::new()
            .add_custom_ignore_filename(custom_ignore1)
            .add_custom_ignore_filename(custom_ignore2)
            .build()
            .add_child(td.path());
        assert!(err.is_none());
        assert!(ig.matched("foo", false).is_whitelist());
    }

    #[test]
    fn ignore_over_gitignore() {
        let td = tmpdir();
        wfile(td.path().join(".gitignore"), "foo");
        wfile(td.path().join(".ignore"), "!foo");

        let (ig, err) = IgnoreBuilder::new().build().add_child(td.path());
        assert!(err.is_none());
        assert!(ig.matched("foo", false).is_whitelist());
    }

    #[test]
    fn exclude_lowest() {
        let td = tmpdir();
        wfile(td.path().join(".gitignore"), "!foo");
        wfile(td.path().join(".ignore"), "!bar");
        mkdirp(td.path().join(".git/info"));
        wfile(td.path().join(".git/info/exclude"), "foo\nbar\nbaz");

        let (ig, err) = IgnoreBuilder::new().build().add_child(td.path());
        assert!(err.is_none());
        assert!(ig.matched("baz", false).is_ignore());
        assert!(ig.matched("foo", false).is_whitelist());
        assert!(ig.matched("bar", false).is_whitelist());
    }

    #[test]
    fn errored() {
        let td = tmpdir();
        wfile(td.path().join(".gitignore"), "{foo");

        let (_, err) = IgnoreBuilder::new().build().add_child(td.path());
        assert!(err.is_some());
    }

    #[test]
    fn errored_both() {
        let td = tmpdir();
        wfile(td.path().join(".gitignore"), "{foo");
        wfile(td.path().join(".ignore"), "{bar");

        let (_, err) = IgnoreBuilder::new().build().add_child(td.path());
        assert_eq!(2, partial(err.expect("an error")).len());
    }

    #[test]
    fn errored_partial() {
        let td = tmpdir();
        mkdirp(td.path().join(".git"));
        wfile(td.path().join(".gitignore"), "{foo\nbar");

        let (ig, err) = IgnoreBuilder::new().build().add_child(td.path());
        assert!(err.is_some());
        assert!(ig.matched("bar", false).is_ignore());
    }

    #[test]
    fn errored_partial_and_ignore() {
        let td = tmpdir();
        wfile(td.path().join(".gitignore"), "{foo\nbar");
        wfile(td.path().join(".ignore"), "!bar");

        let (ig, err) = IgnoreBuilder::new().build().add_child(td.path());
        assert!(err.is_some());
        assert!(ig.matched("bar", false).is_whitelist());
    }

    #[test]
    fn not_present_empty() {
        let td = tmpdir();

        let (_, err) = IgnoreBuilder::new().build().add_child(td.path());
        assert!(err.is_none());
    }

    #[test]
    fn stops_at_git_dir() {
        let td = tmpdir();
        mkdirp(td.path().join(".git"));
        mkdirp(td.path().join("foo/.git"));
        wfile(td.path().join(".gitignore"), "foo");
        wfile(td.path().join(".ignore"), "bar");

        let ig0 = IgnoreBuilder::new().build();
        let (ig1, err) = ig0.add_child(td.path());
        assert!(err.is_none());
        let (ig2, err) = ig1.add_child(ig1.path().join("foo"));
        assert!(err.is_none());

        assert!(ig1.matched("foo", false).is_ignore());
        assert!(ig2.matched("foo", false).is_none());

        assert!(ig1.matched("bar", false).is_ignore());
        assert!(ig2.matched("bar", false).is_ignore());
    }

    #[test]
    fn absolute_parent() {
        let td = tmpdir();
        mkdirp(td.path().join(".git"));
        mkdirp(td.path().join("foo"));
        wfile(td.path().join(".gitignore"), "bar");

        let ig0 = IgnoreBuilder::new().build();
        let (ig1, err) = ig0.add_child(td.path().join("foo"));
        assert!(err.is_none());
        assert!(ig1.matched("bar", false).is_none());

        let ig0 = IgnoreBuilder::new().build();
        let (ig1, err) = ig0.add_parents(td.path().join("foo"));
        assert!(err.is_none());
        let (ig2, err) = ig1.add_child(td.path().join("foo"));
        assert!(err.is_none());
        assert!(ig2.matched("bar", false).is_ignore());
    }

    #[test]
    fn absolute_parent_anchored() {
        let td = tmpdir();
        mkdirp(td.path().join(".git"));
        mkdirp(td.path().join("src/llvm"));
        wfile(td.path().join(".gitignore"), "/llvm/\nfoo");

        let ig0 = IgnoreBuilder::new().build();
        let (ig1, err) = ig0.add_parents(td.path().join("src"));
        assert!(err.is_none());
        let (ig2, err) = ig1.add_child("src");
        assert!(err.is_none());

        assert!(ig1.matched("llvm", true).is_none());
        assert!(ig2.matched("llvm", true).is_none());
        assert!(ig2.matched("src/llvm", true).is_none());
        assert!(ig2.matched("foo", false).is_ignore());
        assert!(ig2.matched("src/foo", false).is_ignore());
    }

    #[test]
    fn absolute_parent_rules_through_empty_directories() {
        for name in
            [".ignore", ".gitignore", ".customignore", ".git/info/exclude"]
        {
            let td = tmpdir();
            mkdirp(td.path().join(".git/info"));
            let root = td.path().join("a/b");
            let child = root.join("c/d");
            mkdirp(&child);
            wfile(td.path().join(name), "blocked\n!allowed");

            let ig = IgnoreBuilder::new()
                .git_global(false)
                .add_custom_ignore_filename(".customignore")
                .build();
            let (ig, err) = ig.add_parents(&root);
            assert!(err.is_none());
            let (ig, err) = ig.add_child(&root);
            assert!(err.is_none());
            let (ig, err) = ig.add_child(root.join("c"));
            assert!(err.is_none());
            let (ig, err) = ig.add_child(&child);
            assert!(err.is_none());

            assert!(ig.matched(child.join("blocked"), false).is_ignore());
            assert!(ig.matched(child.join("allowed"), false).is_whitelist());
            assert!(ig.matched(child.join("other"), false).is_none());
        }
    }

    #[test]
    fn absolute_parent_repository_without_rules() {
        let td = tmpdir();
        mkdirp(td.path().join(".git"));
        let root = td.path().join("a/b");
        mkdirp(&root);
        wfile(root.join(".gitignore"), "blocked");

        let ig = IgnoreBuilder::new().git_global(false).build();
        let (ig, err) = ig.add_parents(&root);
        assert!(err.is_none());
        let (ig, err) = ig.add_child(&root);
        assert!(err.is_none());

        assert!(ig.matched(root.join("blocked"), false).is_ignore());
        assert!(ig.matched(root.join("other"), false).is_none());
    }

    #[test]
    fn absolute_parent_matchers_are_cached_across_roots() {
        let td = tmpdir();
        mkdirp(td.path().join(".git"));
        mkdirp(td.path().join("src/build"));
        mkdirp(td.path().join("tests/build"));
        wfile(td.path().join(".gitignore"), "tests/**/build/\n");

        let ig0 = IgnoreBuilder::new().build();
        let (src_parents, err) = ig0.add_parents(td.path().join("src"));
        assert!(err.is_none());
        let (src, err) = src_parents.add_child(td.path().join("src"));
        assert!(err.is_none());
        let (tests_parents, err) = ig0.add_parents(td.path().join("tests"));
        assert!(err.is_none());
        let (tests, err) = tests_parents.add_child(td.path().join("tests"));
        assert!(err.is_none());

        assert!(Arc::ptr_eq(&src_parents.inner, &tests_parents.inner));
        assert!(src.matched("build", true).is_none());
        assert!(tests.matched("build", true).is_ignore());
    }

    #[test]
    fn multi_root_gitignore_order_independent() {
        let td = tmpdir();
        let cwd = std::env::current_dir().unwrap();
        let root = td.path().strip_prefix(&cwd).unwrap_or(td.path());
        let src_root = root.join("src");
        let tests_root = root.join("tests");

        mkdirp(td.path().join(".git"));
        mkdirp(td.path().join("src"));
        mkdirp(td.path().join("tests"));
        wfile(td.path().join(".gitignore"), "src/invalid\n");
        wfile(td.path().join("src/invalid"), "x");
        wfile(td.path().join("src/valid"), "x");
        wfile(td.path().join("tests/valid"), "x");

        let ig0 = IgnoreBuilder::new().build();

        let (src_parents, err) = ig0.add_parents(&src_root);
        assert!(err.is_none());
        let (src, err) = src_parents.add_child(&src_root);
        assert!(err.is_none());
        let (tests_parents, err) = ig0.add_parents(&tests_root);
        assert!(err.is_none());
        let (tests, err) = tests_parents.add_child(&tests_root);
        assert!(err.is_none());

        assert!(Arc::ptr_eq(&src_parents.inner, &tests_parents.inner));
        assert_ne!(
            src.absolute_base.as_ref().unwrap().as_path(),
            tests.absolute_base.as_ref().unwrap().as_path()
        );
        assert!(src.matched(src_root.join("invalid"), false).is_ignore());
        assert!(src.matched(src_root.join("valid"), false).is_none());
        assert!(tests.matched(tests_root.join("valid"), false).is_none());

        let ig0 = IgnoreBuilder::new().build();
        let (tests_parents, err) = ig0.add_parents(&tests_root);
        assert!(err.is_none());
        let (tests, err) = tests_parents.add_child(&tests_root);
        assert!(err.is_none());
        let (src_parents, err) = ig0.add_parents(&src_root);
        assert!(err.is_none());
        let (src, err) = src_parents.add_child(&src_root);
        assert!(err.is_none());

        assert!(src.matched(src_root.join("invalid"), false).is_ignore());
        assert!(src.matched(src_root.join("valid"), false).is_none());
        assert!(tests.matched(tests_root.join("valid"), false).is_none());
    }

    #[test]
    fn multi_root_custom_ignore_order_independent() {
        let td = tmpdir();
        let cwd = std::env::current_dir().unwrap();
        let root = td.path().strip_prefix(&cwd).unwrap_or(td.path());
        let alpha_root = root.join("alpha");
        let beta_root = root.join("beta");

        mkdirp(td.path().join("alpha"));
        mkdirp(td.path().join("beta"));
        wfile(td.path().join(".rgignore"), "beta/**/*.svg\n");
        wfile(td.path().join("alpha/a.txt"), "x");
        wfile(td.path().join("beta/x.svg"), "x");

        let ig0 = IgnoreBuilder::new()
            .add_custom_ignore_filename(".rgignore")
            .ignore(false)
            .git_ignore(false)
            .git_global(false)
            .git_exclude(false)
            .build();

        let (alpha_parents, err) = ig0.add_parents(&alpha_root);
        assert!(err.is_none());
        let (alpha, err) = alpha_parents.add_child(&alpha_root);
        assert!(err.is_none());
        let (beta_parents, err) = ig0.add_parents(&beta_root);
        assert!(err.is_none());
        let (beta, err) = beta_parents.add_child(&beta_root);
        assert!(err.is_none());

        assert_ne!(
            alpha.absolute_base.as_ref().unwrap().as_path(),
            beta.absolute_base.as_ref().unwrap().as_path()
        );
        assert!(alpha.matched(alpha_root.join("a.txt"), false).is_none());
        assert!(beta.matched(beta_root.join("x.svg"), false).is_ignore());
    }

    #[test]
    fn git_info_exclude_in_linked_worktree() {
        let td = tmpdir();
        let git_dir = td.path().join(".git");
        mkdirp(git_dir.join("info"));
        wfile(git_dir.join("info/exclude"), "ignore_me");
        mkdirp(git_dir.join("worktrees/linked-worktree"));
        let commondir_path =
            || git_dir.join("worktrees/linked-worktree/commondir");
        mkdirp(td.path().join("linked-worktree"));
        let worktree_git_dir_abs = format!(
            "gitdir: {}",
            git_dir.join("worktrees/linked-worktree").to_str().unwrap(),
        );
        wfile(td.path().join("linked-worktree/.git"), &worktree_git_dir_abs);

        wfile(commondir_path(), "../..");
        let ib = IgnoreBuilder::new().build();
        let (ignore, err) = ib.add_child(td.path().join("linked-worktree"));
        assert!(err.is_none());
        assert!(ignore.matched("ignore_me", false).is_ignore());

        let without_required_git =
            IgnoreBuilder::new().require_git(false).build();
        let (ignore, err) =
            without_required_git.add_child(td.path().join("linked-worktree"));
        assert!(err.is_none());
        assert!(ignore.matched("ignore_me", false).is_ignore());

        wfile(commondir_path(), git_dir.to_str().unwrap());
        let (ignore, err) = ib.add_child(td.path().join("linked-worktree"));
        assert!(err.is_none());
        assert!(ignore.matched("ignore_me", false).is_ignore());

        assert!(std::fs::remove_file(commondir_path()).is_ok());
        let (_, err) = ib.add_child(td.path().join("linked-worktree"));
        assert!(err.is_none());

        wfile(td.path().join("linked-worktree/.git"), "garbage");
        let (_, err) = ib.add_child(td.path().join("linked-worktree"));
        assert!(err.is_none());

        wfile(td.path().join("linked-worktree/.git"), "gitdir: garbage");
        let (_, err) = ib.add_child(td.path().join("linked-worktree"));
        assert!(err.is_none());
    }
}
