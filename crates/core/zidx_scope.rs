use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    ffi::{CStr, OsStr},
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use crate::flags::HiArgs;

use super::{
    DiskDirRec, DiskFileRec, DiskStrSpan, FILE_FLAG_HIDDEN_DEFAULT,
    FILE_FLAG_IN_HIDDEN_DIR, FILE_FLAG_SYMLINK, HDR_FLAG_FOLLOW_READY,
    HDR_FLAG_HAD_WALK_ERRORS, HDR_FLAG_HAS_NESTED_GIT, HDR_FLAG_HAS_NON_UTF8,
    IndexMode, LoadedIndex, build_index_for_root, dir_rel_cstr,
    index_exec::build_repo_ignore_walk,
    index_file_path, load_index, open_indexed_dir_owned, run_scoped_workers,
    should_retry_walk_error_index, spawn_background_index_build,
    spawn_background_index_build_urgent, spawn_opportunistic_index_refresh,
    zidx_codec,
    zidx_vfs::{
        DirEntryKind, OwnedDirFd, RawDirRef, RawRootDir, RootDirHandle,
        is_valid_basename, join_rel, push_rel_segments, raw_dir_has_entry,
        raw_dir_has_regular_file, stat_root_rel,
    },
};

#[inline]
pub(super) fn is_rel_or_descendant(rel: &str, prefix: &str) -> bool {
    rel == prefix
        || (rel.starts_with(prefix)
            && rel.as_bytes().get(prefix.len()) == Some(&b'/'))
}

#[inline]
pub(super) fn rel_within_sub<'a>(
    rel: &'a str,
    sub_prefix: Option<&str>,
) -> Option<&'a str> {
    match sub_prefix {
        None => Some(rel),
        Some(sp) if rel == sp => Some(""),
        Some(sp) => rel.strip_prefix(sp)?.strip_prefix('/'),
    }
}

#[inline]
pub(super) fn rel_has_dot_component(rel: &str) -> bool {
    rel.starts_with('.') || rel.contains("/.")
}

#[inline]
pub(super) fn format_display_path(
    user_root: &Path,
    has_implicit: bool,
    rel: &str,
) -> PathBuf {
    let mut out =
        if has_implicit { PathBuf::new() } else { user_root.to_path_buf() };
    push_rel_segments(&mut out, rel);
    out
}

/// Restores `p` to its first `len` bytes without reallocating (unlike `pop`, keeps the
/// user's spelling of the root such as `dir//`).
#[inline]
pub(super) fn truncate_path(p: &mut PathBuf, len: usize) {
    let mut v = std::mem::take(p).into_os_string().into_encoded_bytes();
    v.truncate(len);
    // SAFETY: `len` was captured at a valid `OsStr` boundary before `PathBuf::push` appended UTF-8 segments.
    *p = PathBuf::from(unsafe {
        std::ffi::OsString::from_encoded_bytes_unchecked(v)
    });
}

#[inline]
pub(super) fn matches_any_basename_suffix(
    name: &str,
    suffixes: Option<&[Vec<u8>]>,
) -> bool {
    suffixes.is_none_or(|list| {
        list.iter().any(|suf| name.as_bytes().ends_with(suf))
    })
}

/// Evaluates ripgrep's file-level precedence: positive `-g` whitelist beats `-t`/`-T`,
/// negative `-g` ignore rejects immediately, and `Match::None` consults `types`.
#[inline]
pub(super) fn glob_or_type_allows_file(
    disp_path: &Path,
    rel_path: &Path,
    check_globs: bool,
    globs: &ignore::overrides::Override,
    check_types: bool,
    types: &ignore::types::Types,
) -> bool {
    if check_globs && !globs.is_empty() {
        match globs.matched(disp_path, false) {
            ignore::Match::Whitelist(_) => return true,
            ignore::Match::Ignore(_) => return false,
            ignore::Match::None => {}
        }
    }
    !(check_types
        && !types.is_empty()
        && types.matched(rel_path, false).is_ignore())
}

pub(super) const IGNORE_NAMES: [(&CStr, &str); 3] = [
    (c".gitignore", ".gitignore"),
    (c".ignore", ".ignore"),
    (c".rgignore", ".rgignore"),
];

#[inline]
pub(super) fn is_ignore_name(name: &str) -> bool {
    IGNORE_NAMES.iter().any(|&(_, n)| n == name)
}

/// `true` when no `/`-ancestor of `rel` (nor `rel` itself when `include_self`) is a `-g`-ignored dir.
fn ancestors_pass(
    globs: &ignore::overrides::Override,
    user_root: &Path,
    has_implicit: bool,
    rel: &str,
    include_self: bool,
) -> bool {
    if globs.num_ignores() == 0 {
        return true;
    }
    let mut iter = rel
        .match_indices('/')
        .map(|(i, _)| &rel[..i])
        .chain(include_self.then_some(rel));
    if has_implicit {
        return iter
            .all(|anc| !globs.matched(Path::new(anc), true).is_ignore());
    }
    let mut buf = user_root.to_path_buf();
    let base_len = buf.as_os_str().len();
    for anc in iter {
        push_rel_segments(&mut buf, anc);
        let ignored = globs.matched(&buf, true).is_ignore();
        truncate_path(&mut buf, base_len);
        if ignored {
            return false;
        }
    }
    true
}

pub(super) fn dir_allowed_by_globs(
    globs: &ignore::overrides::Override,
    user_root: &Path,
    has_implicit: bool,
    local_dir_rel: &str,
) -> bool {
    globs.is_empty()
        || local_dir_rel.is_empty()
        || ancestors_pass(globs, user_root, has_implicit, local_dir_rel, true)
}

pub(super) fn passes_globs_and_types(
    args: &HiArgs,
    user_root: &Path,
    has_implicit: bool,
    rel_path: &str,
) -> bool {
    let p_rel = Path::new(rel_path);
    if !args.globs().is_empty() {
        if !ancestors_pass(
            args.globs(),
            user_root,
            has_implicit,
            rel_path,
            false,
        ) {
            return false;
        }
        let check_types = !args.types().is_empty();
        if has_implicit {
            return glob_or_type_allows_file(
                p_rel,
                p_rel,
                true,
                args.globs(),
                check_types,
                args.types(),
            );
        }
        return glob_or_type_allows_file(
            &join_rel(user_root, rel_path),
            p_rel,
            true,
            args.globs(),
            check_types,
            args.types(),
        );
    }
    args.types().is_empty() || !args.types().matched(p_rel, false).is_ignore()
}

#[inline]
pub(super) fn local_dir_within_max_depth(
    local_dir_rel: &str,
    max_depth: Option<usize>,
) -> bool {
    let Some(max_d) = max_depth else { return true };
    if local_dir_rel.is_empty() {
        max_d >= 1
    } else {
        2 + memchr::memchr_iter(b'/', local_dir_rel.as_bytes()).count()
            <= max_d
    }
}

#[inline]
pub(super) fn local_file_within_max_depth(
    local_file_rel: &str,
    max_depth: Option<usize>,
) -> bool {
    let Some(max_d) = max_depth else { return true };
    memchr::memchr_iter(b'/', local_file_rel.as_bytes()).count() < max_d
}

/// Shared "is this indexed dir in scope" gate returning `(full_rel, local_rel)`; `Err` on a corrupt pool.
#[inline]
pub(super) fn indexed_dir_in_scope<'a>(
    idx: &'a LoadedIndex,
    drec: &DiskDirRec,
    skip_hidden_dirs: bool,
    follow: bool,
    sub_prefix: Option<&str>,
    max_depth: Option<usize>,
) -> Result<Option<(&'a str, &'a str)>, ()> {
    if (skip_hidden_dirs && drec.is_hidden_default())
        || (!follow && drec.is_follow_only())
        || (drec.is_follow_only() && drec.is_follow_unsafe())
    {
        return Ok(None);
    }
    let dir_rel = idx.str_at(drec.rel_off, drec.rel_len()).ok_or(())?;
    Ok(rel_within_sub(dir_rel, sub_prefix)
        .filter(|local| local_dir_within_max_depth(local, max_depth))
        .map(|local| (dir_rel, local)))
}

fn changed_dir_walk_root(
    args: &HiArgs,
    user_root: &Path,
    has_implicit: bool,
    local_dir_rel: &str,
) -> PathBuf {
    let base: PathBuf = if has_implicit {
        args.cwd().components().collect()
    } else if user_root.is_absolute() {
        user_root.components().collect()
    } else {
        args.cwd().join(user_root).components().collect()
    };
    join_rel(&base, local_dir_rel)
}

#[derive(Clone, Copy)]
pub(super) struct QueryScope<'a> {
    pub args: &'a HiArgs,
    pub idx: &'a LoadedIndex,
    pub idx_root: &'a Path,
    pub user_root: &'a Path,
    pub has_implicit: bool,
    pub sub_prefix: Option<&'a str>,
}

#[derive(Default)]
pub(super) struct DirtyDeltaStats {
    pub delta_files: usize,
    /// A subdirectory the index has never seen exists, whether or not ignore rules hide it.
    pub saw_new_subdir: bool,
}

/// Finds an indexed directory by path; `dirs` is written sorted by relative path.
pub(super) fn find_dir<'a>(
    idx: &'a LoadedIndex,
    rel: &str,
) -> Option<&'a DiskDirRec> {
    let dirs = idx.dirs();
    dirs.binary_search_by(|d| {
        idx.str_at(d.rel_off, d.rel_len()).unwrap_or("").cmp(rel)
    })
    .ok()
    .map(|i| &dirs[i])
}

/// Membership in `skipped_dirs` / `skipped_files`, which are written sorted and deduplicated.
fn sorted_spans_contain(
    idx: &LoadedIndex,
    spans: &[DiskStrSpan],
    rel: &str,
) -> bool {
    spans
        .binary_search_by(|sp| {
            idx.str_at(sp.off, sp.len).unwrap_or("").cmp(rel)
        })
        .is_ok()
}

/// `true` when the index was built knowing directory `rel`, either walked or skipped as ignored.
pub(super) fn is_indexed_or_skipped_dir(
    idx: &LoadedIndex,
    follow: bool,
    rel: &str,
) -> bool {
    find_dir(idx, rel).is_some_and(|d| {
        !d.is_follow_only() || (follow && !d.is_follow_unsafe())
    }) || sorted_spans_contain(idx, idx.skipped_dirs(), rel)
}

#[inline]
pub(super) fn child_rel<'b>(dir_rel: &str, name: &'b str) -> Cow<'b, str> {
    if dir_rel.is_empty() {
        Cow::Borrowed(name)
    } else {
        Cow::Owned(format!("{dir_rel}/{name}"))
    }
}

impl<'a> QueryScope<'a> {
    #[inline]
    pub fn display_path(&self, rel_path: &str) -> PathBuf {
        format_display_path(self.user_root, self.has_implicit, rel_path)
    }

    #[inline]
    pub fn full_rel<'b>(&self, local_rel: &'b str) -> Cow<'b, str> {
        match self.sub_prefix {
            Some(sp) if !sp.is_empty() => {
                Cow::Owned(format!("{sp}/{local_rel}"))
            }
            _ => Cow::Borrowed(local_rel),
        }
    }

    #[inline]
    fn nested_git_probe_path(&self) -> String {
        match self.sub_prefix {
            Some(sp) if !sp.is_empty() => format!("{sp}/__zrg_sub__/.git"),
            _ => "__zrg_sub__/.git".to_owned(),
        }
    }

    #[inline]
    pub fn push_dir_base(&self, local_dir_rel: &str, out: &mut PathBuf) {
        out.clear();
        if !self.has_implicit {
            out.push(self.user_root);
        }
        push_rel_segments(out, local_dir_rel);
    }

    /// Zero-allocation file-level `-g` / `-t` / `-T` check for a directory that already passed
    /// `dir_allowed_by_globs`, reusing `disp_buf` (set to `push_dir_base(local_dir_rel)` at `base_len`).
    #[inline]
    pub fn file_passes_prechecked_dir(
        &self,
        name_str: &str,
        check_globs: bool,
        check_types: bool,
        base_len: usize,
        disp_buf: &mut PathBuf,
    ) -> bool {
        if !check_globs && !check_types {
            return true;
        }
        if !check_globs {
            return !self
                .args
                .types()
                .matched(Path::new(name_str), false)
                .is_ignore();
        }
        disp_buf.push(name_str);
        let ok = glob_or_type_allows_file(
            disp_buf,
            Path::new(name_str),
            true,
            self.args.globs(),
            check_types,
            self.args.types(),
        );
        truncate_path(disp_buf, base_len);
        ok
    }

    #[inline]
    pub fn passes_globs_and_types(&self, rel_path: &str) -> bool {
        passes_globs_and_types(
            self.args,
            self.user_root,
            self.has_implicit,
            rel_path,
        )
    }

    /// Checks whether any hidden-by-default ancestor of `full_rel` (and `local_rel` itself
    /// when `include_self` is `true`) lacks a positive `-g` whitelist override.
    pub fn has_unwhitelisted_hidden(
        &self,
        full_rel: &str,
        local_rel: &str,
        include_self: bool,
    ) -> bool {
        if local_rel.is_empty() {
            return false;
        }
        let prefix_offset = full_rel.len().saturating_sub(local_rel.len());
        let mut search_from = 0usize;
        loop {
            let (local_end, done) = match local_rel[search_from..].find('/') {
                Some(pos) => (search_from + pos, false),
                None if include_self => (local_rel.len(), true),
                None => break,
            };
            let anc_local = &local_rel[..local_end];
            if anc_local
                .rsplit_once('/')
                .map_or(anc_local, |(_, b)| b)
                .starts_with('.')
                && self.idx.dir_is_hidden_default(
                    &full_rel[..(prefix_offset + local_end)],
                )
                && (self.args.globs().is_empty()
                    || self.args.globs().num_whitelists() == 0
                    || !self
                        .args
                        .globs()
                        .matched(&self.display_path(anc_local), true)
                        .is_whitelist())
            {
                return true;
            }
            if done {
                break;
            }
            search_from = local_end + 1;
        }
        false
    }

    #[inline]
    pub fn has_whitelist_globs(&self) -> bool {
        !self.args.globs().is_empty() && self.args.globs().num_whitelists() > 0
    }

    pub fn hidden_file_visible(&self, fid: usize) -> bool {
        let has_glob_wl = self.has_whitelist_globs();
        let has_types = !self.args.types().is_empty();
        if !has_glob_wl && !has_types {
            return false;
        }
        let Some(frec) = self.idx.file_at(fid) else { return false };
        if (frec.flags & FILE_FLAG_HIDDEN_DEFAULT) == 0 {
            return true;
        }
        if (frec.flags & FILE_FLAG_IN_HIDDEN_DIR) != 0 && !has_glob_wl {
            return false;
        }
        let Some(full_rel) = self.idx.reconstruct_file_rel(fid) else {
            return false;
        };
        let Some(local_rel) = rel_within_sub(&full_rel, self.sub_prefix)
        else {
            return false;
        };
        if self.has_unwhitelisted_hidden(&full_rel, local_rel, false) {
            return false;
        }
        let Some(name_str) = self.idx.str_at(frec.name_off, frec.name_len)
        else {
            return false;
        };
        if !name_str.starts_with('.') {
            return true;
        }
        (has_glob_wl
            && self
                .args
                .globs()
                .matched(&self.display_path(local_rel), false)
                .is_whitelist())
            || (has_types
                && self
                    .args
                    .types()
                    .matched(Path::new(local_rel), false)
                    .is_whitelist())
    }

    #[inline]
    pub fn rec_visible_name(
        &self,
        fid: usize,
        frec: &DiskFileRec,
        req_suffixes: Option<&[Vec<u8>]>,
    ) -> Option<&'a str> {
        if !self.args.follow() && (frec.flags & FILE_FLAG_SYMLINK) != 0 {
            return None;
        }
        let name = self.idx.rec_name(frec)?;
        if !is_valid_basename(name)
            || !matches_any_basename_suffix(name, req_suffixes)
        {
            return None;
        }
        if !self.args.hidden()
            && (frec.flags & FILE_FLAG_HIDDEN_DEFAULT) != 0
            && !self.hidden_file_visible(fid)
        {
            return None;
        }
        Some(name)
    }

    /// Returns up to two `[start, end)` index spans in `self.idx.dirs()` covering every directory
    /// whose `rel` can pass `rel_within_sub(_, self.sub_prefix)`, or `None` if a probed string-pool
    /// block fails checksum verification.
    #[inline]
    pub fn sub_scoped_dir_spans(&self) -> Option<[std::ops::Range<usize>; 2]> {
        let dirs = self.idx.dirs();
        let Some(sp) = self.sub_prefix.filter(|s| !s.is_empty()) else {
            return Some([0..dirs.len(), 0..0]);
        };
        let corrupt = std::cell::Cell::new(false);
        let get_rel = |d: &DiskDirRec| -> &str {
            match self.idx.str_at(d.rel_off, d.rel_len()) {
                Some(s) => s,
                None => {
                    corrupt.set(true);
                    ""
                }
            }
        };
        let exact = dirs.partition_point(|d| get_rel(d) < sp);
        if corrupt.get() {
            return None;
        }
        let exact_end = if dirs.get(exact).is_some_and(|d| get_rel(d) == sp) {
            exact + 1
        } else {
            exact
        };
        if corrupt.get() {
            return None;
        }
        let pref = format!("{sp}/");
        let sub_start = exact_end
            + dirs[exact_end..]
                .partition_point(|d| get_rel(d) < pref.as_str());
        if corrupt.get() {
            return None;
        }
        let sub_end = sub_start
            + dirs[sub_start..]
                .partition_point(|d| get_rel(d).starts_with(pref.as_str()));
        (!corrupt.get()).then_some([exact..exact_end, sub_start..sub_end])
    }

    pub fn follow_is_safe(&self) -> bool {
        if (self.idx.hdr.flags & HDR_FLAG_FOLLOW_READY) != 0 {
            return true;
        }
        let Some(spans) = self.sub_scoped_dir_spans() else {
            return false;
        };
        let dirs = self.idx.dirs();
        let has_globs = !self.args.globs().is_empty();
        for range in spans {
            for drec in &dirs[range] {
                if !drec.is_follow_unsafe() {
                    continue;
                }
                let Some(d_rel) =
                    self.idx.str_at(drec.rel_off, drec.rel_len())
                else {
                    return false;
                };
                let Some(local_d) = rel_within_sub(d_rel, self.sub_prefix)
                else {
                    continue;
                };
                if has_globs
                    && !local_d.is_empty()
                    && self
                        .args
                        .globs()
                        .matched(&self.display_path(local_d), true)
                        .is_ignore()
                {
                    continue;
                }
                return false;
            }
        }
        true
    }

    pub fn followed_file_symlinks_intact(
        &self,
        skip_hidden_dirs: bool,
    ) -> bool {
        if !self.args.follow() {
            return true;
        }
        let Some(spans) = self.sub_scoped_dir_spans() else {
            return false;
        };
        let dirs = self.idx.dirs();
        for range in spans {
            for drec in &dirs[range] {
                if (skip_hidden_dirs && drec.is_hidden_default())
                    || (drec.is_follow_only() && drec.is_follow_unsafe())
                {
                    continue;
                }
                let Some(dr) = self.idx.str_at(drec.rel_off, drec.rel_len())
                else {
                    return false;
                };
                if rel_within_sub(dr, self.sub_prefix).is_none() {
                    continue;
                }
                let Some(dir_recs) = self.idx.dir_files(drec) else {
                    return false;
                };
                let start = drec.first_file as usize;
                for (off_i, frec) in dir_recs.iter().enumerate() {
                    if (frec.flags & FILE_FLAG_SYMLINK) == 0 {
                        continue;
                    }
                    if !self.args.hidden()
                        && (frec.flags & FILE_FLAG_HIDDEN_DEFAULT) != 0
                        && !self.hidden_file_visible(start + off_i)
                    {
                        continue;
                    }
                    let Some(nm) = self.idx.rec_name(frec) else {
                        return false;
                    };
                    if !is_valid_basename(nm) {
                        return false;
                    }
                    let full = join_rel(self.idx_root, dr).join(nm);
                    match fs::metadata(&full) {
                        Ok(tm) if !tm.is_file() => return false,
                        Err(_) if fs::symlink_metadata(&full).is_ok() => {
                            return false;
                        }
                        _ => {}
                    }
                }
            }
        }
        true
    }

    #[inline]
    pub fn can_supplement_dot_git(&self) -> bool {
        self.sub_prefix.is_none()
            && (self.idx.hdr.flags & HDR_FLAG_HAS_NESTED_GIT) == 0
            && self.args.stats().is_none()
    }

    pub fn dot_git_excluded(&self) -> bool {
        let globs = self.args.globs();
        let git_dir_ignored = |rel_git: &str| -> bool {
            globs.matched(&self.display_path(rel_git), true).is_ignore()
                || (globs
                    .matched(
                        &self.display_path(&format!("{rel_git}/HEAD")),
                        false,
                    )
                    .is_ignore()
                    && globs
                        .matched(
                            &self.display_path(&format!("{rel_git}/objects")),
                            true,
                        )
                        .is_ignore())
        };
        if self.sub_prefix.is_none() {
            if globs.is_empty() {
                return false;
            }
            let is_file = self
                .idx_root
                .join(".git")
                .symlink_metadata()
                .is_ok_and(|m| m.is_file());
            let ok = if is_file {
                globs.matched(&self.display_path(".git"), false).is_ignore()
            } else {
                git_dir_ignored(".git")
            };
            if !ok {
                return false;
            }
        }
        if (self.idx.hdr.flags & HDR_FLAG_HAS_NESTED_GIT) != 0 {
            if globs.is_empty() {
                return false;
            }
            let base = self.nested_git_probe_path();
            if !git_dir_ignored(&base)
                || !globs.matched(&self.display_path(&base), false).is_ignore()
            {
                return false;
            }
        }
        true
    }

    pub fn globs_compatible_with_skipped_dirs(&self) -> bool {
        let globs = self.args.globs();
        if globs.is_empty() || globs.num_whitelists() == 0 {
            return true;
        }
        let dot_git_supp = self.args.hidden() && self.can_supplement_dot_git();
        if self.sub_prefix.is_none()
            && !dot_git_supp
            && globs.matched(&self.display_path(".git"), true).is_whitelist()
        {
            return false;
        }
        if (self.idx.hdr.flags & HDR_FLAG_HAS_NESTED_GIT) != 0 {
            if globs
                .matched(
                    &self.display_path(&self.nested_git_probe_path()),
                    true,
                )
                .is_whitelist()
            {
                return false;
            }
            let nested_git_recorded = self
                .idx
                .skipped_dirs()
                .iter()
                .chain(self.idx.skipped_files().iter())
                .any(|sp| {
                    self.idx
                        .str_at(sp.off, sp.len)
                        .is_some_and(|s| s.ends_with("/.git"))
                });
            if !nested_git_recorded
                && self.args.required_basename_suffixes().is_none_or(|sufs| {
                    sufs.iter().any(|s| b".git".ends_with(s.as_slice()))
                })
            {
                return false;
            }
        }
        let mut has_whitelisted_sd = false;
        for sd_sp in self.idx.skipped_dirs() {
            let Some(sd_full) = self.idx.str_at(sd_sp.off, sd_sp.len) else {
                return false;
            };
            if let Some(sd) = rel_within_sub(sd_full, self.sub_prefix)
                && globs.matched(&self.display_path(sd), true).is_whitelist()
            {
                has_whitelisted_sd = true;
                break;
            }
        }
        if has_whitelisted_sd
            && self.try_whitelisted_skipped_dir_entries().is_none()
        {
            return false;
        }
        for g in self.args.raw_positive_globs() {
            let trimmed = g.trim_start_matches("**/");
            if !self.args.hidden()
                && (trimmed.starts_with('.')
                    || trimmed.contains("/.")
                    || trimmed.contains("{.")
                    || trimmed.contains(",.")
                    || matches!(trimmed.as_bytes().first(), Some(b'?' | b'[')))
            {
                return false;
            }
            if self.args.hidden()
                && !dot_git_supp
                && (trimmed == ".git"
                    || trimmed.starts_with(".git/")
                    || trimmed.contains("/.git")
                    || trimmed.contains("{.git")
                    || trimmed.contains(",.git"))
            {
                return false;
            }
            if trimmed.contains('/') {
                let mut expanded_dirs = Vec::new();
                let lead = trimmed
                    .find(['*', '?', '['])
                    .map_or(trimmed, |p| &trimmed[..p])
                    .trim_end_matches('/');
                let has_clean_dirs =
                    crate::flags::expand_clean_rel_dir_prefixes(
                        lead,
                        2048,
                        &mut expanded_dirs,
                    );
                for sd_sp in self.idx.skipped_dirs() {
                    let Some(sd_full) = self.idx.str_at(sd_sp.off, sd_sp.len)
                    else {
                        return false;
                    };
                    if let Some(sd) = rel_within_sub(sd_full, self.sub_prefix)
                        .filter(|s| !s.is_empty())
                    {
                        let overlaps = if has_clean_dirs {
                            expanded_dirs.iter().any(|p| {
                                std::str::from_utf8(p).is_ok_and(|ps| {
                                    ps == sd
                                        || ps.strip_prefix(sd).is_some_and(
                                            |r| r.starts_with('/'),
                                        )
                                })
                            })
                        } else {
                            trimmed.starts_with(sd)
                                || trimmed.contains('{')
                                || matches!(
                                    trimmed.as_bytes().first(),
                                    Some(b'*' | b'?' | b'[')
                                )
                        };
                        if overlaps {
                            return false;
                        }
                    }
                }
            }
        }
        true
    }

    pub fn verify_ancestors_and_symlinks(
        &self,
        known_ig_rels: &HashSet<String>,
        skip_hidden_dirs: bool,
    ) -> bool {
        if ancestor_scope_has_stale_ignore_or_nested_git(
            self.idx,
            self.idx_root,
            self.sub_prefix,
            known_ig_rels,
        ) || !self.followed_file_symlinks_intact(skip_hidden_dirs)
        {
            crate::telemetry::record_index_miss(
                crate::telemetry::MISS_STALE_ZIDX,
            );
            spawn_background_index_build_urgent(self.idx_root);
            return false;
        }
        true
    }

    pub fn eval_parallel_glob_slice_chunks<T: Send>(
        &self,
        min_parallel_files: usize,
        check_visibility: bool,
        want_disp_base: bool,
        want_full_disp: bool,
        dir_ok: impl Fn(usize, &DiskDirRec) -> bool,
        emit_hit: impl Fn(usize, &[u8], &str, &Path, &mut Vec<T>) + Sync,
    ) -> Vec<Vec<T>> {
        const SLICE_FILES: u32 = 1_024;
        let dirs = self.idx.dirs();
        let exact_suffix = check_visibility
            && self.args.exact_watcher_wildcard_suffixes().is_some();
        let max_w = if exact_suffix { 4 } else { 16 };
        let n_workers =
            max_w.min(self.args.intra_file_threads().max(1)).max(1);
        let check_globs = !self.args.effective_globs_empty() && !exact_suffix;
        let check_types = !self.args.types().is_empty() && !exact_suffix;
        let need_disp = check_globs || want_disp_base || want_full_disp;
        let req_suffixes = self.args.required_basename_suffixes();

        let Some(spans) = self.sub_scoped_dir_spans() else {
            return Vec::new();
        };
        let span_len = spans[0].len() + spans[1].len();
        let mut slices = Vec::with_capacity(span_len.min(256) + 16);
        let mut scoped_files = 0usize;
        for range in spans {
            for di in range {
                let drec = &dirs[di];
                if drec.num_files == 0 || !dir_ok(di, drec) {
                    continue;
                }
                scoped_files += drec.num_files as usize;
                let (mut cur, end_all) =
                    (drec.first_file, drec.first_file + drec.num_files);
                while cur < end_all {
                    let step_end = (cur + SLICE_FILES).min(end_all);
                    slices.push((di as u32, cur, step_end));
                    cur = step_end;
                }
            }
        }
        if slices.is_empty() {
            return Vec::new();
        }

        let eval_slice = |sl: (u32, u32, u32),
                          globs: &ignore::overrides::Override,
                          types: &ignore::types::Types,
                          cached_dir: &mut (u32, bool),
                          disp_buf: &mut PathBuf,
                          out: &mut Vec<T>| {
            let (di, f_start, f_end) = sl;
            let drec = &dirs[di as usize];
            let Some(ldr) = self
                .idx
                .str_at(drec.rel_off, drec.rel_len())
                .and_then(|dr| rel_within_sub(dr, self.sub_prefix))
            else {
                return;
            };
            if cached_dir.0 != di {
                let ok = !check_globs
                    || dir_allowed_by_globs(
                        globs,
                        self.user_root,
                        self.has_implicit,
                        ldr,
                    );
                if ok && need_disp {
                    self.push_dir_base(ldr, disp_buf);
                }
                *cached_dir = (di, ok);
            }
            if !cached_dir.1 {
                return;
            }
            let Some(recs) = self.idx.files_range(f_start, f_end) else {
                return;
            };
            let sl_base = f_start as usize;
            for (off_i, frec) in recs.iter().enumerate() {
                let fid = sl_base + off_i;
                let Some(name_str) = (if check_visibility {
                    self.rec_visible_name(fid, frec, req_suffixes)
                } else {
                    self.idx.rec_name(frec).filter(|s| {
                        matches_any_basename_suffix(s, req_suffixes)
                    })
                }) else {
                    continue;
                };
                if check_globs {
                    let base_len = disp_buf.as_os_str().len();
                    disp_buf.push(name_str);
                    if glob_or_type_allows_file(
                        disp_buf,
                        Path::new(name_str),
                        true,
                        globs,
                        check_types,
                        types,
                    ) {
                        emit_hit(fid, &[], name_str, disp_buf, out);
                    }
                    truncate_path(disp_buf, base_len);
                } else if !check_types
                    || !types.matched(Path::new(name_str), false).is_ignore()
                {
                    if want_full_disp {
                        let base_len = disp_buf.as_os_str().len();
                        disp_buf.push(name_str);
                        emit_hit(fid, &[], name_str, disp_buf, out);
                        truncate_path(disp_buf, base_len);
                    } else {
                        emit_hit(
                            fid,
                            disp_buf.as_os_str().as_encoded_bytes(),
                            name_str,
                            Path::new(""),
                            out,
                        );
                    }
                }
            }
        };

        let (globs, types) = (self.args.globs(), self.args.types());
        let n_workers =
            if scoped_files < min_parallel_files || slices.len() <= 2 {
                1
            } else {
                n_workers.min(slices.len())
            };
        if n_workers == 1 {
            let mut cached_dir = (u32::MAX, false);
            let mut disp_buf =
                PathBuf::with_capacity(if need_disp { 192 } else { 0 });
            let mut out = Vec::new();
            for &sl in &slices {
                eval_slice(
                    sl,
                    globs,
                    types,
                    &mut cached_dir,
                    &mut disp_buf,
                    &mut out,
                );
            }
            return if out.is_empty() { Vec::new() } else { vec![out] };
        }
        let batch_sz = slices.len().div_ceil(n_workers * 4).max(1);
        let num_batches = slices.len().div_ceil(batch_sz);
        let slots: Vec<Mutex<Vec<T>>> =
            (0..num_batches).map(|_| Mutex::new(Vec::new())).collect();
        let next_b = AtomicUsize::new(0);
        run_scoped_workers(n_workers, 256 * 1024, || {
            let mut cached_dir = (u32::MAX, false);
            let mut disp_buf =
                PathBuf::with_capacity(if need_disp { 192 } else { 0 });
            loop {
                let bi = next_b.fetch_add(1, Ordering::Relaxed);
                let b_start = bi * batch_sz;
                if b_start >= slices.len() {
                    break;
                }
                let b_end = (b_start + batch_sz).min(slices.len());
                let mut local_out = Vec::new();
                for &sl in &slices[b_start..b_end] {
                    eval_slice(
                        sl,
                        globs,
                        types,
                        &mut cached_dir,
                        &mut disp_buf,
                        &mut local_out,
                    );
                }
                if !local_out.is_empty() {
                    *slots[bi].lock().unwrap() = local_out;
                }
            }
        });
        slots.into_iter().map(|sl| sl.into_inner().unwrap()).collect()
    }

    #[inline]
    pub fn scoped_dir_rels(
        &self,
        drec: &DiskDirRec,
        skip_hidden_dirs: bool,
    ) -> Result<Option<(&'a str, &'a str)>, ()> {
        indexed_dir_in_scope(
            self.idx,
            drec,
            skip_hidden_dirs,
            self.args.follow(),
            self.sub_prefix,
            self.args.max_depth(),
        )
    }

    /// [`Self::scoped_dir_rels`] plus the `-g`-whitelist check on hidden directories.
    #[inline]
    pub fn scoped_dir_local_rel(
        &self,
        drec: &DiskDirRec,
        skip_hidden_dirs: bool,
    ) -> Result<Option<&'a str>, ()> {
        Ok(self.scoped_dir_rels(drec, skip_hidden_dirs)?.and_then(
            |(dir_rel, local_dir_rel)| {
                (self.args.hidden()
                    || !drec.is_hidden_default()
                    || !self.has_unwhitelisted_hidden(
                        dir_rel,
                        local_dir_rel,
                        true,
                    ))
                .then_some(local_dir_rel)
            },
        ))
    }

    /// Shared live dirty-directory resolver (directory sweep fast-skip + scoped `WalkBuilder` delta).
    pub fn resolve_dirty_dirs_delta(
        &self,
        root_raw: RawRootDir<'_>,
        sorted_changed_dirs: &[u32],
        include_surviving_indexed: bool,
        mut on_local_rel: impl FnMut(&str, bool) -> bool,
    ) -> Option<DirtyDeltaStats> {
        let dirs = self.idx.dirs();
        let mut stats = DirtyDeltaStats::default();

        for &di in sorted_changed_dirs {
            let drec = &dirs[di as usize];
            let Some(ch_dir) = self.idx.str_at(drec.rel_off, drec.rel_len())
            else {
                continue;
            };
            let Some(local_dir_rel) = rel_within_sub(ch_dir, self.sub_prefix)
            else {
                continue;
            };
            if !local_dir_within_max_depth(
                local_dir_rel,
                self.args.max_depth(),
            ) {
                continue;
            }
            if !self.args.hidden()
                && self.has_unwhitelisted_hidden(ch_dir, local_dir_rel, true)
            {
                continue;
            }
            let Some(dir_cstr) = dir_rel_cstr(self.idx, drec) else {
                spawn_background_index_build(self.idx_root);
                return None;
            };
            let dfd = match open_indexed_dir_owned(
                root_raw,
                dir_cstr,
                ch_dir,
                self.args.follow(),
            ) {
                Ok(d) => d,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => {
                    spawn_background_index_build(self.idx_root);
                    return None;
                }
            };

            let ch_start = drec.first_file as usize;
            let Some(ch_recs) = self.idx.dir_files(drec) else {
                spawn_background_index_build(self.idx_root);
                return None;
            };
            let known_map: HashMap<&str, (usize, bool)> = ch_recs
                .iter()
                .enumerate()
                .filter_map(|(off_i, frec)| {
                    self.idx.rec_name(frec).map(|s| {
                        (
                            s,
                            (
                                ch_start + off_i,
                                (frec.flags & FILE_FLAG_SYMLINK) != 0,
                            ),
                        )
                    })
                })
                .collect();

            let mut live_known_fids = Vec::new();
            let Some(need_walk) = self
                .scan_dirty_dir_entries(
                    &dfd,
                    ch_dir,
                    &known_map,
                    include_surviving_indexed,
                    &mut live_known_fids,
                    &mut stats,
                )
                // Inside nested repositories only a full walk decides what a new entry's ignore rules are,
                // and creating or removing a nested `.git` invalidates existing entries even when `!walk`.
                .filter(|&walk| {
                    if walk {
                        !changed_nonroot_dir_has_nested_git_mutation(
                            self.idx,
                            self.idx_root,
                            ch_dir,
                            dfd.raw_opt(),
                        )
                    } else {
                        !dir_toggled_nested_git(
                            self.idx,
                            self.idx_root,
                            ch_dir,
                            dfd.raw_opt(),
                        )
                    }
                })
            else {
                spawn_background_index_build_urgent(self.idx_root);
                return None;
            };
            drop(dfd);
            if !need_walk {
                if include_surviving_indexed && !live_known_fids.is_empty() {
                    let check_globs = !self.args.effective_globs_empty();
                    if check_globs
                        && !dir_allowed_by_globs(
                            self.args.globs(),
                            self.user_root,
                            self.has_implicit,
                            local_dir_rel,
                        )
                    {
                        continue;
                    }
                    let check_types = !self.args.types().is_empty();
                    let req_suf = self.args.required_basename_suffixes();
                    let mut disp_buf =
                        PathBuf::with_capacity(if check_globs {
                            192
                        } else {
                            0
                        });
                    if check_globs {
                        self.push_dir_base(local_dir_rel, &mut disp_buf);
                    }
                    let base_len = disp_buf.as_os_str().len();
                    let mut rel_buf =
                        String::with_capacity(if local_dir_rel.is_empty() {
                            0
                        } else {
                            128
                        });
                    live_known_fids.sort_unstable();
                    for fid in live_known_fids {
                        let frec = &ch_recs[fid - ch_start];
                        let Some(name_str) =
                            self.rec_visible_name(fid, frec, req_suf)
                        else {
                            continue;
                        };
                        if self.file_passes_prechecked_dir(
                            name_str,
                            check_globs,
                            check_types,
                            base_len,
                            &mut disp_buf,
                        ) {
                            if local_dir_rel.is_empty() {
                                let _ = on_local_rel(name_str, false);
                            } else {
                                rel_buf.clear();
                                rel_buf.push_str(local_dir_rel);
                                rel_buf.push('/');
                                rel_buf.push_str(name_str);
                                let _ = on_local_rel(&rel_buf, false);
                            }
                        }
                    }
                }
                continue;
            }

            let abs_ch = join_rel(self.idx_root, ch_dir);
            if !self.walk_dirty_dir(
                &abs_ch,
                ch_dir,
                local_dir_rel,
                &known_map,
                include_surviving_indexed,
                &mut stats,
                &mut on_local_rel,
            ) {
                spawn_background_index_build(self.idx_root);
                return None;
            }
        }

        Some(stats)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_dirty_dir_entries(
        &self,
        dfd: &OwnedDirFd,
        ch_dir: &str,
        known_map: &HashMap<&str, (usize, bool)>,
        include_surviving: bool,
        live_known_fids: &mut Vec<usize>,
        stats: &mut DirtyDeltaStats,
    ) -> Option<bool> {
        use std::ops::ControlFlow::{Break, Continue};
        let max_fs = self.args.max_filesize();
        let check_globs = !self.args.effective_globs_empty();
        let check_types = !self.args.types().is_empty();
        let follow = self.args.follow();
        let outcome = dfd.for_each_entry(
            |name_res, kind| -> std::ops::ControlFlow<Option<bool>> {
                let Ok(name_str) = name_res else { return Break(None) };
                if name_str == ".git" {
                    return Continue(());
                }
                let full_child = || child_rel(ch_dir, name_str);
                match kind {
                    DirEntryKind::Regular => {
                        if let Some(&(fid, was_sym)) = known_map.get(name_str)
                        {
                            if !was_sym {
                                if include_surviving
                                    && max_fs.is_none_or(|lim| {
                                        dfd.stat_entry_str(name_str, false)
                                            .is_some_and(|st| {
                                                st.is_reg() && st.size() <= lim
                                            })
                                    })
                                {
                                    live_known_fids.push(fid);
                                }
                                return Continue(());
                            }
                            if include_surviving {
                                return Break(Some(true));
                            }
                        }
                        let fc = full_child();
                        if sorted_spans_contain(
                            self.idx,
                            self.idx.skipped_files(),
                            fc.as_ref(),
                        ) {
                            return Continue(());
                        }
                        let Some(lc) =
                            rel_within_sub(fc.as_ref(), self.sub_prefix)
                        else {
                            return Continue(());
                        };
                        if (check_globs || check_types)
                            && !glob_or_type_allows_file(
                                &self.display_path(lc),
                                Path::new(lc),
                                check_globs,
                                self.args.globs(),
                                check_types,
                                self.args.types(),
                            )
                        {
                            stats.delta_files += 1;
                            return Continue(());
                        }
                        Break(Some(true))
                    }
                    DirEntryKind::Dir => {
                        if !is_indexed_or_skipped_dir(
                            self.idx,
                            follow,
                            full_child().as_ref(),
                        ) {
                            stats.saw_new_subdir = true;
                            Break(Some(true))
                        } else {
                            Continue(())
                        }
                    }
                    DirEntryKind::Symlink if follow => {
                        if let Some(&(fid, was_sym)) = known_map.get(name_str)
                        {
                            if was_sym {
                                if !include_surviving {
                                    return Continue(());
                                }
                                if let Some(st) =
                                    dfd.stat_entry_str(name_str, true)
                                    && st.is_reg()
                                {
                                    if max_fs.is_none_or(|l| st.size() <= l) {
                                        live_known_fids.push(fid);
                                    }
                                    return Continue(());
                                }
                            }
                            return Break(Some(true));
                        }
                        let fc = full_child();
                        if !is_indexed_or_skipped_dir(
                            self.idx,
                            follow,
                            fc.as_ref(),
                        ) && !sorted_spans_contain(
                            self.idx,
                            self.idx.skipped_files(),
                            fc.as_ref(),
                        ) {
                            Break(Some(true))
                        } else {
                            Continue(())
                        }
                    }
                    _ => Continue(()),
                }
            },
        );
        match outcome {
            Ok(Some(res)) => res,
            Ok(None) => Some(false),
            Err(_) => Some(true),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_dirty_dir(
        &self,
        abs_ch: &Path,
        ch_dir: &str,
        local_dir_rel: &str,
        known_map: &HashMap<&str, (usize, bool)>,
        include_surviving: bool,
        stats: &mut DirtyDeltaStats,
        on_local_rel: &mut impl FnMut(&str, bool) -> bool,
    ) -> bool {
        let follow = self.args.follow();
        // Indexed subfolders are other folders' business; only `ch_dir`'s own children can be indexed,
        // because everything below a new folder is new too.
        let prefix = if ch_dir.is_empty() {
            String::new()
        } else {
            format!("{ch_dir}/")
        };
        let rel_of = |d: &DiskDirRec| {
            self.idx.str_at(d.rel_off, d.rel_len()).unwrap_or("")
        };
        let dirs = self.idx.dirs();
        let first = dirs.partition_point(|d| rel_of(d) < prefix.as_str());
        let known_subdirs: HashSet<String> = dirs[first..]
            .iter()
            .take_while(|d| rel_of(d).starts_with(&prefix))
            .filter(|d| {
                !d.is_follow_only() || (follow && !d.is_follow_unsafe())
            })
            .map(|d| &rel_of(d)[prefix.len()..])
            .filter(|name| !name.contains('/'))
            .map(str::to_owned)
            .collect();
        let saw_nested_git = Arc::new(AtomicBool::new(false));
        let saw_nested_git_flt = Arc::clone(&saw_nested_git);
        let known_basenames: Option<Arc<HashMap<String, bool>>> =
            (!include_surviving).then(|| {
                Arc::new(
                    known_map
                        .iter()
                        .map(|(&s, &(_, sym))| (s.to_owned(), sym))
                        .collect(),
                )
            });
        let kb_flt = known_basenames.clone();
        let walk_ch = changed_dir_walk_root(
            self.args,
            self.user_root,
            self.has_implicit,
            local_dir_rel,
        );
        if follow
            && super::zidx_vfs::canonicalize_clean(&walk_ch).ok().as_deref()
                != Some(&*super::zidx_vfs::clean_verbatim_path(abs_ch))
        {
            return false;
        }
        let mut wb =
            build_repo_ignore_walk(&walk_ch, !self.args.hidden(), follow);
        wb.max_filesize(self.args.max_filesize()).current_dir(self.args.cwd());
        if let Some(max_d) = self.args.max_depth() {
            let dir_depth = if local_dir_rel.is_empty() {
                0
            } else {
                1 + memchr::memchr_iter(b'/', local_dir_rel.as_bytes()).count()
            };
            if dir_depth >= max_d {
                return true;
            }
            wb.max_depth(Some(max_d - dir_depth));
        }
        if !self.args.globs().is_empty() {
            wb.overrides(self.args.globs().clone());
        }
        if !self.args.types().is_empty() {
            wb.types(self.args.types().clone());
        }

        wb.filter_entry(move |dent| {
            if dent.depth() == 0 {
                return true;
            }
            if dent.file_name() == OsStr::new(".git") {
                saw_nested_git_flt
                    .fetch_or(dent.depth() > 1, Ordering::Relaxed);
                return false;
            }
            if let Some(ref kb) = kb_flt
                && dent.depth() == 1
                && !dent.path_is_symlink()
                && dent.file_type().is_some_and(|ft| ft.is_file())
                && dent
                    .file_name()
                    .to_str()
                    .is_some_and(|bn| kb.get(bn) == Some(&false))
            {
                return false;
            }
            let is_known_subdir = dent.depth() == 1
                && dent.file_type().is_some_and(|ft| ft.is_dir())
                && !(follow && dent.path_is_symlink())
                && dent
                    .file_name()
                    .to_str()
                    .is_some_and(|name| known_subdirs.contains(name));
            !is_known_subdir
        });

        for res in wb.build() {
            let Ok(dent) = res else { return false };
            if dent.file_type().is_some_and(|ft| ft.is_dir()) {
                if dent.depth() > 0 {
                    if follow && dent.path_is_symlink() {
                        return false;
                    }
                    stats.saw_new_subdir = true;
                }
                continue;
            }
            if !dent.file_type().is_some_and(|ft| ft.is_file()) {
                continue;
            }
            let Ok(inside) = dent.path().strip_prefix(&walk_ch) else {
                continue;
            };
            let Some(inside_s) = inside.to_str() else { return false };
            if inside_s.is_empty() {
                continue;
            }
            if let Some(ref kb) = known_basenames
                && dent.depth() == 1
                && dent
                    .file_name()
                    .to_str()
                    .and_then(|bn| kb.get(bn))
                    .is_some_and(|&sym| {
                        sym == dent.path_is_symlink() && (!sym || follow)
                    })
            {
                continue;
            }
            #[cfg(windows)]
            let inside_norm = if inside_s.contains('\\') {
                Cow::Owned(inside_s.replace('\\', "/"))
            } else {
                Cow::Borrowed(inside_s)
            };
            #[cfg(not(windows))]
            let inside_norm = Cow::Borrowed(inside_s);
            let local_rel: Cow<'_, str> = if local_dir_rel.is_empty() {
                inside_norm
            } else {
                Cow::Owned(format!("{local_dir_rel}/{inside_norm}"))
            };
            if include_surviving {
                stats.delta_files += 1;
            }
            let hidden_blocked = !self.args.hidden()
                && self.has_unwhitelisted_hidden(
                    self.full_rel(local_rel.as_ref()).as_ref(),
                    local_rel.as_ref(),
                    false,
                );
            if !hidden_blocked
                && self.passes_globs_and_types(local_rel.as_ref())
            {
                let added = on_local_rel(local_rel.as_ref(), true);
                if !include_surviving && added {
                    stats.delta_files += 1;
                }
            }
        }
        // `--hidden` also searches a new nested repository's `.git`, which this walk leaves out.
        !(self.args.hidden() && saw_nested_git.load(Ordering::Relaxed))
    }

    fn try_whitelisted_skipped_dir_entries(
        &self,
    ) -> Option<Vec<(String, String, u64)>> {
        if self.args.follow() || !self.has_whitelist_globs() {
            return None;
        }
        let spec = self.args.watcher_filter_spec();
        if !spec.is_exact || !spec.dir_pref_exact || spec.pos_names.is_some() {
            return None;
        }
        let globs = self.args.globs();
        let mut sd_matches = Vec::new();
        for sd_sp in self.idx.skipped_dirs() {
            let sd_full = self.idx.str_at(sd_sp.off, sd_sp.len)?;
            let Some(sd) = rel_within_sub(sd_full, self.sub_prefix)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            if !globs.matched(&self.display_path(sd), true).is_whitelist() {
                continue;
            }
            let strict_desc = match spec.pos_dir {
                Some(crate::flags::PosDirSpec::Single(p)) => {
                    sd.strip_prefix(p).is_some_and(|r| r.starts_with('/'))
                }
                Some(crate::flags::PosDirSpec::Multi(ref ps)) => {
                    ps.iter().any(|p| {
                        std::str::from_utf8(p).is_ok_and(|s| {
                            sd.strip_prefix(s)
                                .is_some_and(|r| r.starts_with('/'))
                        })
                    })
                }
                None => false,
            };
            if !strict_desc || sd_matches.len() >= 8 {
                return None;
            }
            sd_matches.push((sd_full, sd));
        }
        let mut file_budget = 64usize;
        let mut byte_budget = 4 * 1024 * 1024u64;
        let mut out = Vec::new();
        let mut disp_buf = PathBuf::with_capacity(192);
        for (sd_full, sd_local) in sd_matches {
            let ok = walk_whitelisted_skipped_dir_files(
                self.idx_root,
                self.idx,
                sd_full,
                sd_local,
                self.args.max_depth(),
                &mut file_budget,
                &mut byte_budget,
                |d_local| {
                    self.push_dir_base(d_local, &mut disp_buf);
                    !globs.matched(&disp_buf, true).is_ignore()
                },
                &mut out,
            );
            if !ok {
                return None;
            }
        }
        Some(out)
    }

    pub fn has_any_whitelisted_skipped_file(&self) -> bool {
        if !self.has_whitelist_globs()
            || (self.idx.skipped_files().is_empty()
                && self.idx.skipped_dirs().is_empty())
        {
            return false;
        }
        let req_suffixes = self.args.required_basename_suffixes();
        let mut sf_disp_buf = PathBuf::with_capacity(192);
        for sf_sp in self.idx.skipped_files() {
            let Some(sf_full) = self.idx.str_at(sf_sp.off, sf_sp.len) else {
                continue;
            };
            let Some(sf) = rel_within_sub(sf_full, self.sub_prefix) else {
                continue;
            };
            if !local_file_within_max_depth(sf, self.args.max_depth())
                || !matches_any_basename_suffix(sf, req_suffixes)
            {
                continue;
            }
            self.push_dir_base(sf, &mut sf_disp_buf);
            if self.args.globs().matched(&sf_disp_buf, false).is_whitelist() {
                return true;
            }
        }
        if !self.idx.skipped_dirs().is_empty()
            && let Some(entries) = self.try_whitelisted_skipped_dir_entries()
        {
            for (_sf_full, sf, _len) in entries {
                if !matches_any_basename_suffix(&sf, req_suffixes) {
                    continue;
                }
                self.push_dir_base(&sf, &mut sf_disp_buf);
                if self
                    .args
                    .globs()
                    .matched(&sf_disp_buf, false)
                    .is_whitelist()
                {
                    return true;
                }
            }
        }
        false
    }

    /// Recovers `skipped_files` (and bounded whitelisted `skipped_dirs`) explicitly whitelisted by positive `-g` globs.
    pub fn collect_whitelisted_skipped_files(
        &self,
        mut on_match: impl FnMut(&str, &Path),
    ) {
        if self.args.globs().is_empty()
            || self.args.globs().num_whitelists() == 0
        {
            return;
        }
        let follow_only_dirs: HashSet<&str> = if self.args.follow() {
            HashSet::new()
        } else {
            self.idx
                .dirs()
                .iter()
                .filter(|d| d.is_follow_only())
                .filter_map(|d| self.idx.str_at(d.rel_off, d.rel_len()))
                .collect()
        };
        let mut sf_disp_buf = PathBuf::with_capacity(192);
        let req_suffixes = self.args.required_basename_suffixes();
        let max_fs = self.args.max_filesize();

        for sf_sp in self.idx.skipped_files() {
            let Some(sf_full) = self.idx.str_at(sf_sp.off, sf_sp.len) else {
                continue;
            };
            let Some(sf) = rel_within_sub(sf_full, self.sub_prefix) else {
                continue;
            };
            if !local_file_within_max_depth(sf, self.args.max_depth())
                || !matches_any_basename_suffix(sf, req_suffixes)
            {
                continue;
            }
            self.push_dir_base(sf, &mut sf_disp_buf);
            if !self.args.globs().matched(&sf_disp_buf, false).is_whitelist()
                || (!self.args.hidden()
                    && self.has_unwhitelisted_hidden(sf_full, sf, false))
                || !self.passes_globs_and_types(sf)
            {
                continue;
            }
            if skipped_file_reachable(
                self.idx_root,
                sf_full,
                self.args.follow(),
                &follow_only_dirs,
                max_fs,
            ) {
                on_match(sf, &sf_disp_buf);
            }
        }
        if !self.idx.skipped_dirs().is_empty()
            && let Some(entries) = self.try_whitelisted_skipped_dir_entries()
        {
            for (_sf_full, sf, len) in entries {
                if !local_file_within_max_depth(&sf, self.args.max_depth())
                    || !matches_any_basename_suffix(&sf, req_suffixes)
                    || max_fs.is_some_and(|lim| len > lim)
                {
                    continue;
                }
                self.push_dir_base(&sf, &mut sf_disp_buf);
                if self
                    .args
                    .globs()
                    .matched(&sf_disp_buf, false)
                    .is_whitelist()
                    && self.passes_globs_and_types(&sf)
                {
                    on_match(&sf, &sf_disp_buf);
                }
            }
        }
    }
}

/// Recursively enumerates regular files inside a bounded whitelisted `skipped_dir`.
#[allow(clippy::too_many_arguments)]
pub(super) fn walk_whitelisted_skipped_dir_files(
    idx_root: &Path,
    idx: &LoadedIndex,
    sd_full: &str,
    sd_local: &str,
    max_depth: Option<usize>,
    file_budget: &mut usize,
    byte_budget: &mut u64,
    mut dir_allowed: impl FnMut(&str) -> bool,
    out: &mut Vec<(String, String, u64)>,
) -> bool {
    if sd_full.is_empty()
        || sd_local.is_empty()
        || sd_full.split('/').any(|seg| {
            seg == ".git" || !super::zidx_vfs::is_valid_basename(seg)
        })
    {
        return false;
    }
    let sd_parent = sd_full.rsplit_once('/').map_or("", |(d, _)| d);
    if find_dir(idx, sd_parent).is_none_or(DiskDirRec::is_follow_only) {
        return false;
    }
    match fs::symlink_metadata(super::zidx_vfs::join_rel(idx_root, sd_full)) {
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => return false,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
        Err(_) => return false,
    }
    if !local_dir_within_max_depth(sd_local, max_depth)
        || !dir_allowed(sd_local)
    {
        return true;
    }
    let mut stack = vec![(sd_full.to_owned(), sd_local.to_owned(), 0usize)];
    while let Some((cur_full, cur_local, rel_depth)) = stack.pop() {
        if rel_depth > 16 {
            return false;
        }
        let rd =
            match fs::read_dir(super::zidx_vfs::join_rel(idx_root, &cur_full))
            {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return false,
            };
        for ent_res in rd {
            let Ok(ent) = ent_res else { return false };
            let os_name = ent.file_name();
            let Some(name) = os_name.to_str().filter(|s| {
                *s != ".git" && super::zidx_vfs::is_valid_basename(s)
            }) else {
                return false;
            };
            let Ok(ft) = ent.file_type() else { return false };
            if ft.is_symlink() {
                return false;
            }
            let child_full = format!("{cur_full}/{name}");
            let child_local = format!("{cur_local}/{name}");
            if ft.is_dir() {
                if local_dir_within_max_depth(&child_local, max_depth)
                    && dir_allowed(&child_local)
                {
                    stack.push((child_full, child_local, rel_depth + 1));
                }
            } else if ft.is_file() {
                if !local_file_within_max_depth(&child_local, max_depth) {
                    continue;
                }
                if *file_budget == 0 {
                    return false;
                }
                *file_budget -= 1;
                let len = match ent.metadata() {
                    Ok(m) => m.len(),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        continue;
                    }
                    Err(_) => return false,
                };
                let Some(rem) = byte_budget.checked_sub(len) else {
                    return false;
                };
                *byte_budget = rem;
                out.push((child_full, child_local, len));
            } else {
                return false;
            }
        }
    }
    true
}

pub(super) fn ancestor_scope_has_stale_ignore_or_nested_git(
    idx: &LoadedIndex,
    idx_root: &Path,
    sub_prefix: Option<&str>,
    known_ig_rels: &HashSet<String>,
) -> bool {
    let Some(sp) = sub_prefix.filter(|s| !s.is_empty()) else { return false };
    std::iter::once("")
        .chain(sp.match_indices('/').map(|(i, _)| &sp[..i]))
        .any(|anc| {
            dir_has_untracked_ignore(idx_root, anc, None, known_ig_rels)
                || dir_toggled_nested_git(idx, idx_root, anc, None)
        })
}

fn had_indexed_dot_git(idx: &LoadedIndex, rel: &str) -> bool {
    if (idx.hdr.flags & HDR_FLAG_HAS_NESTED_GIT) == 0 {
        return false;
    }
    let dot_git = format!("{rel}/.git");
    if sorted_spans_contain(idx, idx.skipped_dirs(), &dot_git)
        || sorted_spans_contain(idx, idx.skipped_files(), &dot_git)
    {
        return true;
    }
    let igs = idx.ignore_files();
    let pos = igs.partition_point(|ig| {
        idx.str_at(ig.rel_off, ig.rel_len).unwrap_or("") < dot_git.as_str()
    });
    igs.get(pos).is_some_and(|ig| {
        idx.str_at(ig.rel_off, ig.rel_len).is_some_and(|s| {
            s == dot_git
                || s.strip_prefix(&dot_git).is_some_and(|r| r.starts_with('/'))
        })
    })
}

#[inline]
pub(super) fn dir_toggled_nested_git(
    idx: &LoadedIndex,
    idx_root: &Path,
    drel: &str,
    dir_opt: Option<RawDirRef<'_>>,
) -> bool {
    if drel.is_empty() {
        return false;
    }
    let live_has_dot_git = match dir_opt {
        Some(dir) => raw_dir_has_entry(dir, c".git", false),
        None => {
            join_rel(idx_root, drel).join(".git").symlink_metadata().is_ok()
        }
    };
    live_has_dot_git != had_indexed_dot_git(idx, drel)
}

#[inline]
pub(super) fn changed_nonroot_dir_has_nested_git_mutation(
    idx: &LoadedIndex,
    idx_root: &Path,
    drel: &str,
    dir_opt: Option<RawDirRef<'_>>,
) -> bool {
    if drel.is_empty() {
        return false;
    }
    let live_has_dot_git = match dir_opt {
        Some(dir) => raw_dir_has_entry(dir, c".git", false),
        None => {
            join_rel(idx_root, drel).join(".git").symlink_metadata().is_ok()
        }
    };
    if live_has_dot_git || had_indexed_dot_git(idx, drel) {
        return true;
    }
    drel.match_indices('/').any(|(i, _)| {
        let anc = &drel[..i];
        !anc.is_empty()
            && (had_indexed_dot_git(idx, anc)
                || join_rel(idx_root, anc)
                    .join(".git")
                    .symlink_metadata()
                    .is_ok())
    })
}

pub(super) fn dir_has_untracked_ignore_or_nested_git(
    idx: &LoadedIndex,
    idx_root: &Path,
    drel: &str,
    dir_opt: Option<RawDirRef<'_>>,
    known_ig_rels: &HashSet<String>,
) -> bool {
    dir_has_untracked_ignore(idx_root, drel, dir_opt, known_ig_rels)
        || changed_nonroot_dir_has_nested_git_mutation(
            idx, idx_root, drel, dir_opt,
        )
}

pub(super) fn dir_has_untracked_ignore(
    idx_root: &Path,
    drel: &str,
    dir_opt: Option<RawDirRef<'_>>,
    known_ig_rels: &HashSet<String>,
) -> bool {
    for (ign_cstr, ign_name) in IGNORE_NAMES {
        let full_ig = if drel.is_empty() {
            ign_name.to_owned()
        } else {
            format!("{drel}/{ign_name}")
        };
        if known_ig_rels.contains(full_ig.as_str()) {
            continue;
        }
        let exists = if let Some(dir) = dir_opt {
            raw_dir_has_regular_file(dir, ign_cstr)
        } else {
            join_rel(idx_root, &full_ig).metadata().is_ok_and(|m| m.is_file())
        };
        if exists {
            return true;
        }
    }
    false
}

/// `true` when folder `drel`, open as `dir`, holds an ignore file or a repository that the index was
/// built without. `known_ig_rels` comes from [`ignore_stamps_match`].
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn dir_gained_ignore_or_git(
    idx_root: &Path,
    drel: &str,
    dir: RawDirRef<'_>,
    known_ig_rels: &HashSet<String>,
) -> bool {
    dir_has_untracked_ignore(idx_root, drel, Some(dir), known_ig_rels)
        || (!drel.is_empty()
            && raw_dir_has_entry(dir, c".git", false)
            && ![".git", ".git/HEAD"]
                .iter()
                .any(|git| known_ig_rels.contains(&format!("{drel}/{git}"))))
}

fn skipped_file_reachable(
    idx_root: &Path,
    sf_full: &str,
    follow: bool,
    follow_only_dirs: &HashSet<&str>,
    max_fs: Option<u64>,
) -> bool {
    let sf_path = idx_root.join(sf_full);
    if follow {
        return sf_path.metadata().is_ok_and(|m| {
            m.is_file() && max_fs.is_none_or(|l| m.len() <= l)
        });
    }
    for (idx_slash, b) in sf_full.bytes().enumerate() {
        if b == b'/' {
            let anc = &sf_full[..idx_slash];
            if follow_only_dirs.contains(anc)
                || !idx_root
                    .join(anc)
                    .symlink_metadata()
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            {
                return false;
            }
        }
    }
    sf_path.symlink_metadata().is_ok_and(|m| {
        !m.file_type().is_symlink()
            && m.is_file()
            && max_fs.is_none_or(|l| m.len() <= l)
    })
}

/// Streams the `--hidden` `.git` entries (display form, walk order) a stock walk would emit,
/// using one root walk pruned to `.git` so it obeys exactly the same root ignore/glob/type rules.
/// Returns `Ok(false)` once `emit` asks to stop.
pub(super) fn for_each_dot_git_supplement(
    args: &HiArgs,
    idx_root: &Path,
    user_root: &Path,
    has_implicit: bool,
    mut emit: impl FnMut(&Path) -> anyhow::Result<bool>,
) -> anyhow::Result<bool> {
    let git_fs = idx_root.join(".git");
    let Ok(m) = (if args.follow() {
        fs::metadata(&git_fs)
    } else {
        fs::symlink_metadata(&git_fs)
    }) else {
        return Ok(true);
    };
    if !m.is_dir() && !m.is_file() {
        return Ok(true);
    }
    let root_walk = changed_dir_walk_root(args, user_root, has_implicit, "");
    let mut wb = args.walk_builder_for_root(&root_walk);
    wb.filter_entry(|dent| {
        dent.depth() != 1 || dent.file_name() == OsStr::new(".git")
    });
    let (hb, req_suffixes) =
        (args.haystack_builder(), args.required_basename_suffixes());
    let mut disp = PathBuf::with_capacity(192);
    for dent in wb.build().flatten() {
        let depth = dent.depth();
        if depth == 0 || (depth == 1 && m.is_dir()) {
            continue;
        }
        if depth > 1
            && let Some(sufs) = req_suffixes
            && dent.file_type().is_some_and(|ft| !ft.is_dir())
            && !sufs
                .iter()
                .any(|s| dent.file_name().as_encoded_bytes().ends_with(s))
        {
            continue;
        }
        let Some(hs) = hb.build_from_result(Ok(dent)) else { continue };
        let Some(rel) = hs
            .path()
            .strip_prefix(&root_walk)
            .ok()
            .filter(|r| r.to_str().is_some())
        else {
            continue;
        };
        disp.clear();
        if !has_implicit {
            disp.push(user_root);
        }
        disp.push(rel);
        if !emit(&disp)? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn push_dot_git_supplement(
    out: &mut Vec<(PathBuf, Option<(Arc<RootDirHandle>, String)>)>,
    args: &HiArgs,
    idx_root: &Path,
    user_root: &Path,
    has_implicit: bool,
) {
    let _ = for_each_dot_git_supplement(
        args,
        idx_root,
        user_root,
        has_implicit,
        |p| {
            out.push((p.to_path_buf(), None));
            Ok(true)
        },
    );
}

fn check_sub_indexed_in_loaded(
    idx: &LoadedIndex,
    cur: &Path,
    canon_target: &Path,
    allow_hidden_sub: bool,
) -> Option<String> {
    let rel = canon_target.strip_prefix(cur).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        let s = comp.as_os_str().to_str()?;
        if !s.is_empty() && s != "." {
            parts.push(s);
        }
    }
    if parts.is_empty() {
        return None;
    }
    let sub_rel = parts.join("/");
    if find_dir(idx, &sub_rel).is_some_and(|d| {
        !d.is_follow_only() && (allow_hidden_sub || !d.is_hidden_default())
    }) {
        return Some(sub_rel);
    }
    if !rel_has_dot_component(&sub_rel)
        && !idx.skipped_dirs().iter().any(|sd| {
            idx.str_at(sd.off, sd.len)
                .is_some_and(|s| is_rel_or_descendant(&sub_rel, s))
        })
    {
        crate::telemetry::record_index_miss(crate::telemetry::MISS_STALE_ZIDX);
        spawn_opportunistic_index_refresh(cur);
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum WorktreeSeedMode {
    AsyncOnly,
    AutoSearch,
    Forced,
}

fn try_seed_linked_worktree_index(
    wt_root: &Path,
    seed_mode: WorktreeSeedMode,
) -> Option<LoadedIndex> {
    const DISQUALIFYING: u32 =
        HDR_FLAG_HAS_NON_UTF8 | HDR_FLAG_HAD_WALK_ERRORS;
    let wt_paths = zidx_codec::resolve_linked_worktree(wt_root)?;
    let Some(main_idx) = load_index(&wt_paths.main_root) else {
        spawn_background_index_build(&wt_paths.main_root);
        spawn_background_index_build(wt_root);
        return None;
    };
    if (main_idx.hdr.flags & DISQUALIFYING) != 0 {
        spawn_background_index_build(&wt_paths.main_root);
        return None;
    }
    let sync_seed = match seed_mode {
        WorktreeSeedMode::AsyncOnly => false,
        WorktreeSeedMode::AutoSearch => {
            main_idx.hdr.num_files <= 4_096
                && main_idx.file_len <= 4 * 1024 * 1024
        }
        WorktreeSeedMode::Forced => main_idx.hdr.num_files <= 65_536,
    };
    drop(main_idx);
    if sync_seed {
        let _ = build_index_for_root(wt_root, 8);
        // While another process builds, this can still be the index that was just found outdated.
        load_index(wt_root).filter(|i| {
            (i.hdr.flags & DISQUALIFYING) == 0
                && i.matches_live_external_ignores(wt_root)
        })
    } else {
        spawn_background_index_build(wt_root);
        None
    }
}

fn load_usable_query_index(root: &Path) -> Option<LoadedIndex> {
    let idx = load_index(root)?;
    if (idx.hdr.flags & HDR_FLAG_HAD_WALK_ERRORS) != 0 {
        crate::telemetry::record_index_miss(crate::telemetry::MISS_STALE_ZIDX);
        if should_retry_walk_error_index(root, &idx.idx_file) {
            spawn_background_index_build(root);
        }
        return None;
    }
    if (idx.hdr.flags & HDR_FLAG_HAS_NON_UTF8) != 0 {
        crate::telemetry::record_index_miss(
            crate::telemetry::MISS_NON_UTF8_FILENAME,
        );
        if should_retry_walk_error_index(root, &idx.idx_file) {
            spawn_background_index_build(root);
        }
        return None;
    }
    if !idx.matches_live_external_ignores(root) {
        crate::telemetry::record_index_miss(crate::telemetry::MISS_STALE_ZIDX);
        spawn_background_index_build_urgent(root);
        return None;
    }
    Some(idx)
}

fn resolve_index_for_target(
    canon_target: &Path,
    allow_hidden_sub: bool,
    seed_mode: WorktreeSeedMode,
) -> Option<(LoadedIndex, PathBuf, Option<String>)> {
    let load_or_seed = |dir: &Path| {
        load_usable_query_index(dir)
            .or_else(|| try_seed_linked_worktree_index(dir, seed_mode))
            .filter(|i| (i.hdr.flags & HDR_FLAG_HAS_NON_UTF8) == 0)
    };
    if let Some(idx) = load_or_seed(canon_target) {
        return Some((idx, canon_target.to_path_buf(), None));
    }
    // A nested repository answers to its own ignore rules, never to an index of the tree around it.
    if canon_target.join(".git").exists() {
        return None;
    }
    let mut cur = canon_target.parent()?;
    for _ in 0..super::MAX_ANCESTOR_CLIMB {
        if crate::safety_guard::is_umbrella_dir(cur) {
            break;
        }
        if let Some(idx) = load_or_seed(cur)
            && let Some(sub_rel) = check_sub_indexed_in_loaded(
                &idx,
                cur,
                canon_target,
                allow_hidden_sub,
            )
        {
            return Some((idx, cur.to_path_buf(), Some(sub_rel)));
        }
        if cur.join(".git").exists() {
            break;
        }
        let Some(parent) = cur.parent().filter(|&p| p != cur) else { break };
        cur = parent;
    }
    None
}

pub(super) fn resolve_index_for_target_cached(
    canon_target: &Path,
    allow_hidden_sub: bool,
    seed_mode: WorktreeSeedMode,
    cached: &mut Option<(PathBuf, Arc<LoadedIndex>)>,
) -> Option<(Arc<LoadedIndex>, PathBuf, Option<String>)> {
    if let Some((ref cached_root, ref cached_arc)) = *cached {
        if canon_target == cached_root {
            return Some((Arc::clone(cached_arc), cached_root.clone(), None));
        }
        if canon_target.starts_with(cached_root)
            && !canon_target.join(".git").exists()
            && !index_file_path(canon_target).exists()
        {
            let (mut clean_chain, mut cur_anc, mut steps) =
                (true, canon_target.parent(), 0usize);
            while let Some(anc) = cur_anc {
                if anc == cached_root {
                    break;
                }
                steps += 1;
                if steps > super::MAX_ANCESTOR_CLIMB
                    || crate::safety_guard::is_umbrella_dir(anc)
                    || anc.join(".git").exists()
                    || index_file_path(anc).exists()
                {
                    clean_chain = false;
                    break;
                }
                cur_anc = anc.parent();
            }
            if clean_chain
                && cur_anc == Some(cached_root.as_path())
                && let Some(sub_rel) = check_sub_indexed_in_loaded(
                    cached_arc,
                    cached_root,
                    canon_target,
                    allow_hidden_sub,
                )
            {
                return Some((
                    Arc::clone(cached_arc),
                    cached_root.clone(),
                    Some(sub_rel),
                ));
            }
        }
    }
    let (idx, idx_root, sub_prefix) =
        resolve_index_for_target(canon_target, allow_hidden_sub, seed_mode)?;
    let arc = Arc::new(idx);
    *cached = Some((idx_root.clone(), Arc::clone(&arc)));
    Some((arc, idx_root, sub_prefix))
}

pub(super) struct ScopedTargetIndex {
    pub idx: Arc<LoadedIndex>,
    pub idx_root: PathBuf,
    pub sub_prefix: Option<String>,
    pub supplement_dot_git: bool,
}

impl ScopedTargetIndex {
    #[inline]
    pub fn query_scope<'a>(
        &'a self,
        args: &'a HiArgs,
        user_root: &'a Path,
    ) -> QueryScope<'a> {
        QueryScope {
            args,
            idx: &self.idx,
            idx_root: &self.idx_root,
            user_root,
            has_implicit: args.has_implicit_path(),
            sub_prefix: self.sub_prefix.as_deref(),
        }
    }
}

/// Shared root resolution + `-L` / `--hidden` `.git` / `-g` `skipped_dirs` gates
/// used identically by `prepare_indexed_root_search` and `verify_files_root_plan`.
pub(super) fn resolve_and_gate_root_scope(
    args: &HiArgs,
    user_root: &Path,
    canon_root: &Path,
    cached_idx: &mut Option<(PathBuf, Arc<LoadedIndex>)>,
) -> Option<ScopedTargetIndex> {
    let seed_mode = if args.index_mode() == IndexMode::Force {
        WorktreeSeedMode::Forced
    } else if matches!(args.mode(), crate::flags::Mode::Files) {
        WorktreeSeedMode::AsyncOnly
    } else {
        WorktreeSeedMode::AutoSearch
    };
    let Some((idx, idx_root, sub_prefix)) = resolve_index_for_target_cached(
        canon_root,
        args.hidden(),
        seed_mode,
        cached_idx,
    ) else {
        crate::telemetry::record_index_miss(
            crate::telemetry::MISS_COLD_NO_ZIDX,
        );
        return None;
    };
    let scoped = ScopedTargetIndex {
        idx,
        idx_root,
        sub_prefix,
        supplement_dot_git: false,
    };
    let qsc = scoped.query_scope(args, user_root);
    if args.follow() && !qsc.follow_is_safe() {
        crate::telemetry::record_index_miss(crate::telemetry::MISS_FOLLOW);
        return None;
    }
    let mut supplement_dot_git = false;
    if args.hidden()
        && ((scoped.idx.hdr.flags & HDR_FLAG_HAS_NESTED_GIT) != 0
            || fs::symlink_metadata(scoped.idx_root.join(".git")).is_ok())
        && !qsc.dot_git_excluded()
    {
        if qsc.can_supplement_dot_git() {
            supplement_dot_git = true;
        } else {
            crate::telemetry::record_index_miss(
                crate::telemetry::MISS_HIDDEN_DOTGIT,
            );
            return None;
        }
    }
    if !qsc.globs_compatible_with_skipped_dirs() {
        crate::telemetry::record_index_miss(
            crate::telemetry::MISS_GLOB_SKIP_DIR,
        );
        return None;
    }
    Some(ScopedTargetIndex { supplement_dot_git, ..scoped })
}

/// Verifies nanosecond stamps of every recorded ignore file under `root_raw`, returning the
/// relative paths of those that existed at build time.
pub(super) fn ignore_stamps_match(
    idx: &LoadedIndex,
    root_raw: RawRootDir<'_>,
) -> Option<HashSet<String>> {
    let mut known_ig_rels = HashSet::with_capacity(idx.ignore_files().len());
    for ig in idx.ignore_files() {
        let (rel_s, rel_cstr) = idx.pool_cstr(ig.rel_off, ig.rel_len)?;
        let ok = match stat_root_rel(root_raw, rel_cstr, rel_s, true) {
            Ok(st) => {
                ig.existed != 0
                    && st.is_reg()
                    // A nested repository's HEAD only has to exist; `ext_ignore_hash` covers its effects.
                    && (ig.matches_vfs_file(&st)
                        || rel_s.ends_with("/.git/HEAD"))
            }
            Err(_) => ig.existed == 0,
        };
        if !ok {
            return None;
        }
        if ig.existed != 0 {
            known_ig_rels.insert(rel_s.to_owned());
        }
    }
    Some(known_ig_rels)
}

/// Per-repo state verified once per query and reused across targets in the same index root.
pub(super) struct CachedRepoState {
    pub idx_root: PathBuf,
    pub root_dir: Arc<RootDirHandle>,
    pub known_ig_rels: HashSet<String>,
    pub base_candidate_bits: Vec<u64>,
    pub is_all_plan: bool,
}

impl CachedRepoState {
    /// Returns the cached state for `idx_root`, re-verifying ignore stamps (and recomputing
    /// `base_bits`) only when the cache belongs to another root.
    pub fn get_or_verify<'c>(
        cached: &'c mut Option<Self>,
        idx: &LoadedIndex,
        idx_root: &Path,
        base_bits: impl FnOnce() -> Option<(Vec<u64>, bool)>,
    ) -> Option<&'c Self> {
        if !cached.as_ref().is_some_and(|st| st.idx_root == idx_root) {
            let root_dir = RootDirHandle::open(idx_root).ok()?;
            let Some(known_ig_rels) = ignore_stamps_match(idx, root_dir.raw())
            else {
                crate::telemetry::record_index_miss(
                    crate::telemetry::MISS_STALE_ZIDX,
                );
                spawn_background_index_build_urgent(idx_root);
                return None;
            };
            let (base_candidate_bits, is_all_plan) = base_bits()?;
            *cached = Some(Self {
                idx_root: idx_root.to_path_buf(),
                root_dir: Arc::new(root_dir),
                known_ig_rels,
                base_candidate_bits,
                is_all_plan,
            });
        }
        cached.as_ref()
    }
}
