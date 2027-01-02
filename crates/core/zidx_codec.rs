use std::{
    collections::HashMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use grep::regex::TrigramPlan;

pub(super) use super::zidx_vfs::read_bounded_owner_regular_bytes;
use super::{
    LoadedIndex, StatStamp, compute_posting_csum32, encode_varint,
    index_file_path, pack_tri, promote_to_enclosing_git_root,
    zidx_vfs::{self, read_bounded_owner_regular_string},
};
use crate::flags::IndexTarget;

pub(super) const CHUNK_FILE_MASK: u32 = 0x07FF_FFFF;
pub(super) const CHUNK_COUNT_SHIFT: u32 = 27;
pub(super) const SUPERCHUNK_MAX_FILES: u32 = 4;
pub(super) const SUPERCHUNK_MAX_BYTES: u64 = 32 * 1024;
/// Smaller indexes keep every posting list: they cost little, and incremental builds can never
/// restore an elided one.
const STOP_TRIGRAM_MIN_CHUNKS: usize = 512;
const STOP_TRIGRAM_DIVISOR: usize = 2;

#[inline]
pub(super) fn is_stop_trigram(doc_freq: usize, total_chunks: usize) -> bool {
    is_certain_stop_trigram(doc_freq, total_chunks, total_chunks)
}

/// Mid-build form of [`is_stop_trigram`]: with `seen_chunks <= total_chunks <= chunk_upper`,
/// a `true` here guarantees the final verdict is `true` too, so postings can be dropped early.
#[inline]
pub(super) fn is_certain_stop_trigram(
    doc_freq: usize,
    seen_chunks: usize,
    chunk_upper: usize,
) -> bool {
    seen_chunks >= STOP_TRIGRAM_MIN_CHUNKS
        && doc_freq >= chunk_upper / STOP_TRIGRAM_DIVISOR
}

#[inline]
pub(super) fn pack_chunk_span(first_fid: u32, count: u32) -> u32 {
    debug_assert!(first_fid <= CHUNK_FILE_MASK && (1..=32).contains(&count));
    (first_fid & CHUNK_FILE_MASK) | ((count - 1) << CHUNK_COUNT_SHIFT)
}

#[inline]
pub(super) fn unpack_chunk_span(packed: u32) -> (usize, usize) {
    (
        (packed & CHUNK_FILE_MASK) as usize,
        ((packed >> CHUNK_COUNT_SHIFT) as usize) + 1,
    )
}

#[inline]
fn set_bit_range(bits: &mut [u64], start: usize, cnt: usize) {
    if cnt == 0 {
        return;
    }
    let end = start + cnt;
    let (w0, b0) = (start >> 6, start & 63);
    let (w1, b1) = ((end - 1) >> 6, end & 63);
    let hi = if b1 == 0 { !0u64 } else { (1u64 << b1) - 1 };
    if w0 == w1 {
        bits[w0] |= hi & (!0u64 << b0);
    } else {
        bits[w0] |= !0u64 << b0;
        bits[w0 + 1..w1].fill(!0u64);
        bits[w1] |= hi;
    }
}

#[inline]
pub(super) fn mark_chunk_span_bits(
    packed: u32,
    num_files: usize,
    fbits: &mut [u64],
) -> bool {
    let (fid, cnt) = unpack_chunk_span(packed);
    if !fid
        .checked_add(cnt)
        .is_some_and(|e| e <= num_files && e <= fbits.len().saturating_mul(64))
    {
        return false;
    }
    set_bit_range(fbits, fid, cnt);
    true
}

/// Streaming encoder for `ZRGIDX10` Nibble-Pair + RLE postings:
/// - `0x00` + `varint(run - 2)`: `run >= 2` consecutive `+1` deltas.
/// - `0x10..=0xEF`: high nibble `d1` (`1..=14`), low nibble `d2` (`0` = none, `1..=15` = second delta).
/// - `0xF0..=0xF7`: single delta `15 + (b & 7)` (`15..=22`).
/// - `0xF8..=0xFF` + `varint(hi)`: single delta `15 + ((b & 7) | (hi << 3))` (`>= 23`).
#[derive(Clone, Copy, Default)]
pub(super) struct PostingStreamEncoder {
    has_first: bool,
    last_cid: u32,
    run1_len: u32,
    pending_nibble: u8,
}

impl PostingStreamEncoder {
    #[inline]
    pub(super) fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub(super) fn reset(&mut self) {
        *self = Self::default();
    }

    #[inline]
    pub(super) fn last_cid(&self) -> u32 {
        self.last_cid
    }

    #[inline]
    pub(super) fn push(&mut self, cid: u32, out: &mut Vec<u8>) {
        if !self.has_first {
            self.has_first = true;
            self.last_cid = cid;
            encode_varint(cid, out);
            return;
        }
        let d = cid - self.last_cid;
        if d == 0 {
            return;
        }
        self.last_cid = cid;

        if self.run1_len > 0 {
            if d == 1 {
                self.run1_len += 1;
                return;
            }
            let r = std::mem::replace(&mut self.run1_len, 0);
            if r >= 2 {
                out.push(0);
                encode_varint(r - 2, out);
            } else if d <= 15 {
                out.push(0x10 | (d as u8));
                return;
            } else {
                out.push(0x10);
            }
        }

        if self.pending_nibble != 0 {
            let p = std::mem::replace(&mut self.pending_nibble, 0);
            if d <= 15 {
                out.push((p << 4) | (d as u8));
                return;
            }
            out.push(p << 4);
        }

        if d == 1 {
            self.run1_len = 1;
        } else if d <= 14 {
            self.pending_nibble = d as u8;
        } else {
            let rem = d - 15;
            if rem < 8 {
                out.push(0xF0 | (rem as u8));
            } else {
                out.push(0xF8 | ((rem & 7) as u8));
                encode_varint(rem >> 3, out);
            }
        }
    }

    #[inline]
    pub(super) fn finish(&mut self, out: &mut Vec<u8>) {
        let r = std::mem::replace(&mut self.run1_len, 0);
        if r >= 2 {
            out.push(0);
            encode_varint(r - 2, out);
        } else if r == 1 {
            out.push(0x10);
        }
        let p = std::mem::replace(&mut self.pending_nibble, 0);
        if p != 0 {
            out.push(p << 4);
        }
    }
}

#[inline]
fn read_varint_at(slice: &[u8], pos: &mut usize) -> Option<u32> {
    let (mut acc, mut shift) = (0u32, 0u32);
    while *pos < slice.len() {
        let b = slice[*pos];
        *pos += 1;
        if shift == 28 && (b & 0x7f) > 0x0f {
            return None;
        }
        acc |= u32::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Some(acc);
        }
        shift += 7;
        if shift >= 35 {
            return None;
        }
    }
    None
}

#[inline]
pub(super) fn decode_nibrle_core(
    slice: &[u8],
    max_chunks: usize,
    mut on_span: impl FnMut(u32, usize) -> bool,
) -> Option<usize> {
    if slice.is_empty() {
        return Some(0);
    }
    if max_chunks == 0 {
        return None;
    }
    let mut pos = 0usize;
    let mut cur = read_varint_at(slice, &mut pos)
        .filter(|&c| (c as usize) < max_chunks)?;
    if !on_span(cur, 1) {
        return None;
    }
    let mut count = 1usize;
    macro_rules! step_delta {
        ($d:expr) => {{
            let next =
                cur.checked_add($d).filter(|&n| (n as usize) < max_chunks)?;
            cur = next;
            count += 1;
            on_span(next, 1).then_some(())?
        }};
    }
    while pos < slice.len() {
        let b = slice[pos];
        pos += 1;
        if b == 0 {
            let run =
                read_varint_at(slice, &mut pos)?.saturating_add(2) as usize;
            if count.saturating_add(run) > max_chunks
                || (cur as usize).saturating_add(run) >= max_chunks
                || !on_span(cur + 1, run)
            {
                return None;
            }
            cur += run as u32;
            count += run;
        } else if b < 0x10 {
            return None;
        } else if b < 0xF0 {
            step_delta!(u32::from(b >> 4));
            let d2 = u32::from(b & 0x0F);
            if d2 != 0 {
                step_delta!(d2);
            }
        } else {
            let low3 = u32::from(b & 0x07);
            let rem = if (b & 0x08) == 0 {
                low3
            } else {
                low3 | read_varint_at(slice, &mut pos)?.checked_mul(8)?
            };
            step_delta!(15u32.checked_add(rem)?);
        }
    }
    Some(count)
}

/// Decodes into `out`, giving up as soon as there are more than `doc_freq` ids.
pub(super) fn decode_posting_nibrle_checked(
    slice: &[u8],
    out: &mut Vec<u32>,
    doc_freq: usize,
    max_chunks: usize,
) -> bool {
    out.clear();
    if !slice.is_empty() && max_chunks > 0 {
        out.reserve(
            doc_freq
                .min(max_chunks)
                .min(slice.len().saturating_mul(2).saturating_add(32)),
        );
    }
    let ok = decode_nibrle_core(slice, max_chunks, |start, run| {
        if run > doc_freq.saturating_sub(out.len()) {
            return false;
        }
        if run == 1 {
            out.push(start);
        } else {
            out.extend(start..start + run as u32);
        }
        true
    })
    .is_some();
    if !ok {
        out.clear();
    }
    ok
}

pub(super) fn decode_nibrle_to_bits(
    data: &[u8],
    doc_freq: usize,
    total_chunks: usize,
    bits: &mut [u64],
) -> bool {
    if total_chunks > bits.len().saturating_mul(64) {
        return false;
    }
    let mut seen = 0usize;
    let ok = decode_nibrle_core(data, total_chunks, |start, run| {
        seen = seen.saturating_add(run);
        if seen > doc_freq {
            return false;
        }
        if run == 1 {
            bits[(start as usize) >> 6] |= 1u64 << (start & 63);
        } else {
            set_bit_range(bits, start as usize, run);
        }
        true
    }) == Some(doc_freq);
    if !ok {
        bits.fill(0);
    }
    ok
}

pub(super) use crate::telemetry::compute_bytes_checksum;

/// Mixes an ancestor `.git`/`.jj`. A real one is a directory whose own mtime moves on every commit
/// or `git status`, so only its identity counts here.
fn mix_ancestor_vcs(h: &mut u64, tag: &[u8], p: &Path) {
    if !fs::metadata(p).ok().is_some_and(|m| m.is_dir()) {
        return mix_meta_stamp(h, tag, p);
    }
    let Ok(st) = StatStamp::from_path(p, true) else {
        return mix_meta_stamp(h, tag, p);
    };
    *h = compute_bytes_checksum(*h, tag);
    *h = compute_bytes_checksum(*h, p.as_os_str().as_encoded_bytes());
    *h = compute_bytes_checksum(*h, &st.ino.to_le_bytes());
    #[cfg(windows)]
    {
        *h = compute_bytes_checksum(*h, &st.ctime_sec.to_le_bytes());
        *h = compute_bytes_checksum(*h, &st.ctime_nsec.to_le_bytes());
    }
    *h = compute_bytes_checksum(
        *h,
        &[2, u8::from(ignore::gitignore::has_valid_git_head(p))],
    );
}

/// The repository whose `includeIf` outcome governs `dir`: its own, or else the nearest enclosing one,
/// as `(git_dir, work_dir)`.
fn governing_repo(dir: &Path) -> Option<(PathBuf, &Path)> {
    dir.ancestors().find_map(|d| {
        ignore::resolve_verified_git_dirs(d).map(|(_, git_dir)| (git_dir, d))
    })
}

fn mix_meta_stamp(h: &mut u64, tag: &[u8], p: &Path) {
    *h = compute_bytes_checksum(*h, tag);
    *h = compute_bytes_checksum(*h, p.as_os_str().as_encoded_bytes());
    match StatStamp::from_path(p, true) {
        Ok(st) => {
            let mut buf = [0u8; 49];
            buf[0] = 1;
            buf[1..9].copy_from_slice(&st.mtime_sec.to_le_bytes());
            buf[9..17].copy_from_slice(&st.mtime_nsec.to_le_bytes());
            buf[17..25].copy_from_slice(&st.ctime_sec.to_le_bytes());
            buf[25..33].copy_from_slice(&st.ctime_nsec.to_le_bytes());
            buf[33..41].copy_from_slice(&st.size.to_le_bytes());
            buf[41..49].copy_from_slice(&st.ino.to_le_bytes());
            *h = compute_bytes_checksum(*h, &buf);
        }
        Err(_) => *h = compute_bytes_checksum(*h, &[0u8]),
    }
}

#[cfg(unix)]
#[inline]
fn resolve_rel_or_abs(base: &Path, raw: &Path) -> PathBuf {
    if raw.is_absolute() { raw.to_path_buf() } else { base.join(raw) }
}

/// WHY: Verifies reciprocal `(st_dev, st_ino)` handshake between `canon_root/.git` and
/// `<common>/.git/worktrees/<id>/gitdir` plus owner/group-writable ancestor guards so planted
/// `.git` or `commondir` files cannot probe foreign paths or smuggle excludes.
#[cfg(unix)]
fn resolve_verified_worktree_dirs(
    canon_root: &Path,
) -> Option<(PathBuf, PathBuf)> {
    use std::os::unix::fs::MetadataExt;
    let euid = unsafe { libc::geteuid() };
    let dot_git = canon_root.join(".git");
    let (txt, dg_dev, dg_ino) =
        read_bounded_owner_regular_string(&dot_git, 4096)?;
    let gd_str =
        txt.lines().find_map(|l| l.trim().strip_prefix("gitdir:"))?.trim();
    if gd_str.is_empty() {
        return None;
    }
    let wt_cand = resolve_rel_or_abs(canon_root, Path::new(gd_str));
    let wt_meta = fs::symlink_metadata(&wt_cand).ok()?;
    if !wt_meta.is_dir() || wt_meta.uid() != euid {
        return None;
    }
    let (back_txt, _, _) =
        read_bounded_owner_regular_string(&wt_cand.join("gitdir"), 4096)?;
    let back_trimmed = back_txt.trim();
    if back_trimmed.is_empty() {
        return None;
    }
    let bm = fs::symlink_metadata(resolve_rel_or_abs(
        &wt_cand,
        Path::new(back_trimmed),
    ))
    .ok()?;
    if !bm.is_file() || bm.dev() != dg_dev || bm.ino() != dg_ino {
        return None;
    }

    let wt_gitdir = fs::canonicalize(&wt_cand).ok()?;
    let commondir_rel = if let Some((cd_txt, _, _)) =
        read_bounded_owner_regular_string(&wt_cand.join("commondir"), 4096)
    {
        let trimmed = cd_txt.trim();
        (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))?
    } else if wt_gitdir.parent().and_then(|p| p.file_name())
        == Some(std::ffi::OsStr::new("worktrees"))
    {
        PathBuf::from("../..")
    } else {
        return None;
    };

    let common_cand = resolve_rel_or_abs(&wt_gitdir, &commondir_rel);
    let common_meta = fs::symlink_metadata(&common_cand).ok()?;
    if !common_meta.is_dir()
        || common_meta.uid() != euid
        || (common_meta.mode() & 0o1022) != 0
        || (wt_meta.mode() & 0o1022) != 0
    {
        return None;
    }
    let common_gitdir = fs::canonicalize(&common_cand).ok()?;
    if ignore::gitignore::has_sticky_or_world_writable_ancestor(&wt_gitdir)
        || ignore::gitignore::has_sticky_or_world_writable_ancestor(
            &common_gitdir,
        )
        || (common_gitdir.file_name() != Some(std::ffi::OsStr::new(".git"))
            && !common_gitdir.join("HEAD").is_file())
        || wt_gitdir.parent()
            != Some(common_gitdir.join("worktrees").as_path())
    {
        return None;
    }
    Some((wt_gitdir, common_gitdir))
}

fn hash_gitconfig_excludes(h: &mut u64, cfg_path: &Path, home: Option<&Path>) {
    mix_meta_stamp(h, b"gitcfg", cfg_path);
    let Some((txt, _, _)) =
        read_bounded_owner_regular_string(cfg_path, 64 * 1024)
    else {
        return;
    };
    for line in txt.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(['#', ';']) {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("excludesfile")
        {
            let raw = v.trim().trim_matches('"');
            if !raw.is_empty() {
                let resolved = match (raw.strip_prefix("~/"), home) {
                    (Some(rest), Some(hm)) => hm.join(rest),
                    _ => PathBuf::from(raw),
                };
                mix_meta_stamp(h, b"custom_excl", &resolved);
            }
        }
    }
}

/// `HEAD` and the repository's `config` reach the ignore rules only through `includeIf`, whose
/// outcome is mixed in here, so commits, branch switches, and `push -u` keep an index usable.
#[inline]
fn mix_repo_git_state(
    h: &mut u64,
    git_dir: Option<&Path>,
    work_dir: &Path,
    head_tag: &[u8],
    inc_tag: &[u8],
    excl_tag: &[u8],
) {
    if let Some(gd) = git_dir {
        *h = compute_bytes_checksum(*h, head_tag);
        *h = compute_bytes_checksum(
            *h,
            &[u8::from(ignore::gitignore::has_valid_git_head(gd))],
        );
    }
    let (res_excl, inc_cfgs) =
        ignore::gitignore::gitconfig_excludes_and_includes_for_repo(
            git_dir,
            Some(work_dir),
        );
    for inc in &inc_cfgs {
        mix_meta_stamp(h, inc_tag, inc);
    }
    if let Some(re) = res_excl {
        mix_meta_stamp(h, excl_tag, &re);
    }
}

/// Fast `< 15 µs` 64-bit fingerprint over ancestor ignores, global git excludes, and worktree/submodule excludes.
pub(super) fn compute_external_ignore_hash(canon_root: &Path) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let home = crate::proc_shared::user_home_dir();
    let xdg_cfg = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| home.as_ref().map(|hm| hm.join(".config")));

    #[inline]
    fn set_probe<'a>(
        probe: &'a mut PathBuf,
        base: &Path,
        rel: &str,
    ) -> &'a Path {
        probe.clear();
        probe.push(base);
        zidx_vfs::push_rel_segments(probe, rel);
        probe
    }
    let mut probe = PathBuf::with_capacity(canon_root.as_os_str().len() + 32);
    let mut enclosing_repo: Option<(PathBuf, &Path)> = None;

    for anc in canon_root.ancestors().skip(1) {
        for (tag, name) in [
            (&b"anc_ig"[..], ".ignore"),
            (b"anc_rgig", ".rgignore"),
            (b"anc_gitig", ".gitignore"),
        ] {
            mix_meta_stamp(&mut h, tag, set_probe(&mut probe, anc, name));
        }
        mix_ancestor_vcs(
            &mut h,
            b"anc_dotgit",
            set_probe(&mut probe, anc, ".git"),
        );
        mix_ancestor_vcs(
            &mut h,
            b"anc_dotjj",
            set_probe(&mut probe, anc, ".jj"),
        );
        if let Some((common_gd, final_gd)) =
            ignore::resolve_verified_git_dirs(anc)
        {
            mix_meta_stamp(
                &mut h,
                b"anc_excl",
                set_probe(&mut probe, &common_gd, "info/exclude"),
            );
            enclosing_repo.get_or_insert((final_gd, anc));
        }
    }

    // The same resolution the walk uses, so every layout it takes excludes from is covered. A plain
    // `.git` directory's own `info/exclude` is stamped with the index's other in-tree ignore files.
    let own_repo = ignore::resolve_verified_git_dirs(canon_root).map(
        |(common_gd, final_gd)| {
            if common_gd != canon_root.join(".git") {
                mix_meta_stamp(
                    &mut h,
                    b"own_excl",
                    &common_gd.join("info/exclude"),
                );
            }
            (final_gd, canon_root)
        },
    );

    if let Some(ref xdg) = xdg_cfg {
        mix_meta_stamp(
            &mut h,
            b"xdg_git_ig",
            set_probe(&mut probe, xdg, "git/ignore"),
        );
        hash_gitconfig_excludes(
            &mut h,
            set_probe(&mut probe, xdg, "git/config"),
            home.as_deref(),
        );
    }
    if let Some(ref hm) = home {
        hash_gitconfig_excludes(
            &mut h,
            set_probe(&mut probe, hm, ".gitconfig"),
            Some(hm.as_path()),
        );
        mix_meta_stamp(
            &mut h,
            b"home_gitig",
            set_probe(&mut probe, hm, ".gitignore"),
        );
        mix_meta_stamp(
            &mut h,
            b"home_gitig_glob",
            set_probe(&mut probe, hm, ".gitignore_global"),
        );
    }
    if let Some(git_cfg_global) = std::env::var_os("GIT_CONFIG_GLOBAL") {
        hash_gitconfig_excludes(
            &mut h,
            Path::new(&git_cfg_global),
            home.as_deref(),
        );
    }
    let governing = own_repo.or(enclosing_repo);
    mix_repo_git_state(
        &mut h,
        governing.as_ref().map(|(gd, _)| gd.as_path()),
        governing.as_ref().map_or(canon_root, |(_, work_dir)| work_dir),
        b"eff_git_head",
        b"inc_gitcfg",
        b"resolved_global_excl",
    );
    h
}

/// Whether the user's global excludes file has a rule anchored to a directory (`/notes`,
/// `.idea/dict.xml`) and some target's repository root is not `cwd`.
///
/// ripgrep anchors such rules to the working directory. An index is shared by every working
/// directory and anchors them to the repository root, so the two agree only when run from there.
pub(super) fn global_excludes_follow_cwd(
    cwd: &Path,
    targets: &[IndexTarget],
) -> bool {
    let is_anchored = |line: &[u8]| {
        let line = line.trim_ascii();
        let rule = line.strip_prefix(b"!").unwrap_or(line);
        let rule = rule.strip_suffix(b"/").unwrap_or(rule);
        !line.starts_with(b"#")
            && rule.strip_prefix(b"**/").unwrap_or(rule).contains(&b'/')
    };
    targets.iter().any(|target| {
        let IndexTarget::Dir { canon_root, .. } = target else { return false };
        let root = promote_to_enclosing_git_root(canon_root);
        let repo = governing_repo(&root);
        if root == cwd {
            // A plain folder without its own index is served from that of a folder above it.
            let owns_index =
                repo.as_ref().is_none_or(|&(_, work_dir)| work_dir == root)
                    || index_file_path(&root).exists()
                    || !root
                        .ancestors()
                        .skip(1)
                        .take(super::MAX_ANCESTOR_CLIMB)
                        .any(|above| index_file_path(above).exists());
            if owns_index {
                return false;
            }
        }
        let git_dir = repo.as_ref().map(|(git_dir, _)| git_dir.as_path());
        let work_dir =
            repo.as_ref().map_or(root.as_path(), |(_, work_dir)| work_dir);
        let (excludes, _) =
            ignore::gitignore::gitconfig_excludes_and_includes_for_repo(
                git_dir,
                Some(work_dir),
            );
        let Some(file) = excludes
            .and_then(|p| ignore::gitignore::open_safe_ignore_file(&p).ok())
        else {
            return false;
        };
        let mut rules = Vec::new();
        // An unreadable file counts as anchored: the plain walk is always right.
        file.take(ignore::gitignore::MAX_IGNORE_FILE_BYTES)
            .read_to_end(&mut rules)
            .is_err()
            || rules.split(|&b| b == b'\n').any(is_anchored)
    })
}

#[inline]
pub(super) fn is_clean_zidx_rel(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('/')
        && !s
            .as_bytes()
            .iter()
            .any(|&b| b == 0 || (cfg!(windows) && matches!(b, b'\\' | b':')))
        && !s.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

pub(super) fn did_observed_ignores_race(
    observed: &HashMap<PathBuf, Option<u64>>,
) -> bool {
    for (abs_p, obs_val) in observed {
        match obs_val {
            None if ignore::gitignore::open_safe_ignore_file(abs_p)
                .is_ok() =>
            {
                return true;
            }
            None => {}
            Some(walk_fnv) => {
                let Ok(f) = ignore::gitignore::open_safe_ignore_file(abs_p)
                else {
                    return true;
                };
                let mut bytes = Vec::new();
                if f.take(ignore::gitignore::MAX_IGNORE_FILE_BYTES)
                    .read_to_end(&mut bytes)
                    .is_err()
                    || ignore::gitignore::fnv64_bytes(&bytes) != *walk_fnv
                {
                    return true;
                }
            }
        }
    }
    false
}

pub(super) fn is_valid_git_marker(abs_dir: &Path) -> bool {
    ignore::resolve_verified_git_dirs(abs_dir).is_some() || {
        let dot_git = abs_dir.join(".git");
        fs::symlink_metadata(&dot_git)
            .is_ok_and(|m| m.is_file() && m.len() == 0)
            && super::zidx_vfs::open_verified_owner_regular(&dot_git)
                .is_some_and(|(_, m)| m.len() == 0)
    }
}

#[inline]
pub(super) fn is_real_git_repo_marker(abs_dir: &Path) -> bool {
    ignore::resolve_verified_git_dirs(abs_dir).is_some()
}

pub(super) fn collect_nested_git_rel_ignores(
    canon_root: &Path,
    abs_dir: &Path,
    drel: &str,
    out_ig: &mut Vec<(String, bool, StatStamp)>,
) {
    if drel.is_empty() || !is_clean_zidx_rel(drel) {
        return;
    }
    let stamp_rel =
        |abs_p: &Path, rel_key: String| -> (String, bool, StatStamp) {
            match StatStamp::from_regular_path(abs_p) {
                Some(st) => (rel_key, true, st),
                None => (rel_key, false, StatStamp::ZERO),
            }
        };
    let dot_git = abs_dir.join(".git");
    let Ok(gm) = fs::symlink_metadata(&dot_git) else { return };
    let Some((common_gd, final_gd)) =
        ignore::resolve_verified_git_dirs(abs_dir)
    else {
        return;
    };
    if gm.is_file() {
        let gst = StatStamp::from_path(&dot_git, false)
            .unwrap_or_else(|_| StatStamp::from_meta(&gm));
        out_ig.push((format!("{drel}/.git"), true, gst));
    } else {
        out_ig.push(stamp_rel(
            &dot_git.join("HEAD"),
            format!("{drel}/.git/HEAD"),
        ));
        out_ig.push(stamp_rel(
            &zidx_vfs::join_rel(&dot_git, "info/exclude"),
            format!("{drel}/.git/info/exclude"),
        ));
    }
    for cand in [
        zidx_vfs::join_rel(&common_gd, "info/exclude"),
        zidx_vfs::join_rel(&final_gd, "info/exclude"),
    ] {
        if let Some(rel_s) =
            cand.strip_prefix(canon_root).ok().and_then(zidx_vfs::to_slash_rel)
            && is_clean_zidx_rel(&rel_s)
        {
            out_ig.push(stamp_rel(&cand, rel_s.into_owned()));
        }
    }
}

pub(super) fn extract_nested_git_drels<'a>(
    ig_keys: impl IntoIterator<Item = &'a str>,
) -> Vec<String> {
    let mut out: Vec<String> = ig_keys
        .into_iter()
        .filter_map(|s| {
            s.strip_suffix("/.git/HEAD")
                .or_else(|| s.strip_suffix("/.git"))
                .filter(|d| !d.is_empty())
                .map(str::to_owned)
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

pub(super) fn mix_nested_external_ignores(
    mut h: u64,
    canon_root: &Path,
    nested_drels: &[String],
) -> u64 {
    for drel in nested_drels {
        h = compute_bytes_checksum(
            h,
            &ignore::gitignore::fnv64_bytes(drel.as_bytes()).to_le_bytes(),
        );
        let abs_dir = zidx_vfs::join_rel(canon_root, drel);
        let Some((common_gd, final_gd)) =
            ignore::resolve_verified_git_dirs(&abs_dir)
        else {
            h = compute_bytes_checksum(h, &[0xff]);
            continue;
        };
        mix_meta_stamp(
            &mut h,
            b"nested_common_excl",
            &zidx_vfs::join_rel(&common_gd, "info/exclude"),
        );
        if common_gd != final_gd {
            mix_meta_stamp(
                &mut h,
                b"nested_wt_excl",
                &zidx_vfs::join_rel(&final_gd, "info/exclude"),
            );
        }
        mix_repo_git_state(
            &mut h,
            Some(&final_gd),
            &abs_dir,
            b"nested_head",
            b"nested_inc_cfg",
            b"nested_res_excl",
        );
    }
    h
}

pub(super) struct WorktreeGitPaths {
    pub(super) main_root: PathBuf,
    pub(super) main_git_index: PathBuf,
    pub(super) wt_git_index: PathBuf,
}

pub(super) fn resolve_linked_worktree(
    canon_root: &Path,
) -> Option<WorktreeGitPaths> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (wt_gitdir, common_gitdir) =
            resolve_verified_worktree_dirs(canon_root)?;
        if let Some((cfg_txt, _, _)) = read_bounded_owner_regular_string(
            &common_gitdir.join("config"),
            64 * 1024,
        ) {
            let lower = cfg_txt.to_ascii_lowercase();
            if lower.contains("objectformat") && lower.contains("sha256") {
                return None;
            }
        }
        let euid = unsafe { libc::geteuid() };
        let candidate_main = common_gitdir.parent().and_then(|mr| {
            let mr_pb = mr.to_path_buf();
            (mr_pb != canon_root
                && !crate::safety_guard::is_umbrella_dir(&mr_pb)
                && common_gitdir.join("index").is_file()
                && fs::canonicalize(mr_pb.join(".git")).ok().as_deref()
                    == Some(common_gitdir.as_path()))
            .then(|| (mr_pb, common_gitdir.join("index")))
        });
        let (main_root, main_git_index) = match candidate_main {
            Some(pair) => pair,
            None => {
                // Bare-hub worktrees (`hub.git/worktrees/<name>`): seed from any sibling worktree
                // under `common_gitdir/worktrees` that already has a warm `.zidx` on disk!
                let wts_dir = common_gitdir.join("worktrees");
                let rd = fs::read_dir(&wts_dir).ok()?;
                let mut found = None;
                for ent in rd.flatten().take(64) {
                    let Ok(sib_gd) = fs::canonicalize(ent.path()) else {
                        continue;
                    };
                    if sib_gd == wt_gitdir {
                        continue;
                    }
                    let Ok(sib_meta) = fs::symlink_metadata(&sib_gd) else {
                        continue;
                    };
                    if !sib_meta.is_dir()
                        || sib_meta.uid() != euid
                        || (sib_meta.mode() & 0o1022) != 0
                    {
                        continue;
                    }
                    let Some((gd_txt, _, _)) =
                        read_bounded_owner_regular_string(
                            &sib_gd.join("gitdir"),
                            4096,
                        )
                    else {
                        continue;
                    };
                    let sib_dot_git =
                        resolve_rel_or_abs(&sib_gd, Path::new(gd_txt.trim()));
                    let Some(sib_root_raw) = sib_dot_git.parent() else {
                        continue;
                    };
                    let Ok(sib_root) = fs::canonicalize(sib_root_raw) else {
                        continue;
                    };
                    if sib_root == canon_root
                        || crate::safety_guard::is_umbrella_dir(&sib_root)
                    {
                        continue;
                    }
                    if resolve_verified_worktree_dirs(&sib_root)
                        != Some((sib_gd.clone(), common_gitdir.clone()))
                    {
                        continue;
                    }
                    if super::index_file_path(&sib_root).is_file() {
                        found = Some((sib_root, sib_gd.join("index")));
                        break;
                    }
                }
                found?
            }
        };
        let wt_git_index = wt_gitdir.join("index");
        for p in [&main_git_index, &wt_git_index] {
            let m = fs::symlink_metadata(p).ok()?;
            if m.file_type().is_symlink()
                || !m.is_file()
                || m.len() == 0
                || m.len() > (256 << 20)
                || m.uid() != euid
            {
                return None;
            }
        }
        Some(WorktreeGitPaths { main_root, main_git_index, wt_git_index })
    }
    #[cfg(not(unix))]
    {
        let _ = canon_root;
        None
    }
}

#[derive(Clone, Copy)]
pub(super) struct GitDircEntry {
    pub(super) ctime_sec: u32,
    pub(super) ctime_nsec: u32,
    pub(super) mtime_sec: u32,
    pub(super) mtime_nsec: u32,
    pub(super) size: u32,
    pub(super) ino: u32,
    pub(super) oid: [u8; 20],
}

#[inline]
fn be_u32(bytes: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(bytes[off..off + 4].try_into().unwrap())
}

/// Zero-arena streaming visitor over Git binary staging index (`DIRC` v2, v3, and prefix-compressed v4).
pub(super) fn visit_git_dirc_entries(
    bytes: &[u8],
    mut on_entry: impl FnMut(&str, GitDircEntry),
) -> bool {
    if bytes.len() < 32 || &bytes[0..4] != b"DIRC" {
        return false;
    }
    let version = be_u32(bytes, 4);
    if !matches!(version, 2..=4) {
        return false;
    }
    let (count, end_limit) = (be_u32(bytes, 8) as usize, bytes.len() - 20);
    let mut prev_path: Vec<u8> = Vec::with_capacity(256);
    let mut pos = 12usize;

    for _ in 0..count {
        if pos + 62 > end_limit {
            return false;
        }
        let (ctime_sec, ctime_nsec) =
            (be_u32(bytes, pos), be_u32(bytes, pos + 4));
        let (mtime_sec, mtime_nsec) =
            (be_u32(bytes, pos + 8), be_u32(bytes, pos + 12));
        let (ino, mode, size) = (
            be_u32(bytes, pos + 20),
            be_u32(bytes, pos + 24),
            be_u32(bytes, pos + 36),
        );
        let oid: [u8; 20] = bytes[pos + 40..pos + 60].try_into().unwrap();
        let flags =
            u16::from_be_bytes(bytes[pos + 60..pos + 62].try_into().unwrap());

        let hdr_len =
            if version >= 3 && (flags & 0x4000) != 0 { 64 } else { 62 };
        if pos + hdr_len > end_limit {
            return false;
        }

        if version == 4 {
            let mut p = pos + hdr_len;
            if p >= end_limit {
                return false;
            }
            let mut b = bytes[p];
            p += 1;
            let mut strip = usize::from(b & 0x7f);
            while (b & 0x80) != 0 {
                if p >= end_limit {
                    return false;
                }
                b = bytes[p];
                p += 1;
                let Some(next_strip) = strip
                    .checked_add(1)
                    .and_then(|v| v.checked_mul(128))
                    .and_then(|v| v.checked_add(usize::from(b & 0x7f)))
                else {
                    return false;
                };
                strip = next_strip;
            }
            if strip > prev_path.len() {
                return false;
            }
            let Some(nul_rel) = memchr::memchr(0, &bytes[p..end_limit]) else {
                return false;
            };
            prev_path.truncate(prev_path.len() - strip);
            prev_path.extend_from_slice(&bytes[p..p + nul_rel]);
            pos = p + nul_rel + 1;
        } else {
            let Some(nul_rel) =
                memchr::memchr(0, &bytes[pos + hdr_len..end_limit])
            else {
                return false;
            };
            let path_bytes = &bytes[pos + hdr_len..pos + hdr_len + nul_rel];
            let Some(next_pos) = pos
                .checked_add((hdr_len + nul_rel + 1 + 7) & !7)
                .filter(|&np| np <= end_limit)
            else {
                return false;
            };
            pos = next_pos;
            prev_path.clear();
            prev_path.extend_from_slice(path_bytes);
        }

        if ((flags >> 12) & 0x3) == 0
            && (mode & 0o170000) == 0o100000
            && let Ok(path_str) = std::str::from_utf8(&prev_path)
        {
            on_entry(
                path_str,
                GitDircEntry {
                    ctime_sec,
                    ctime_nsec,
                    mtime_sec,
                    mtime_nsec,
                    size,
                    ino,
                    oid,
                },
            );
        }
    }
    true
}

// ============================================================================
// PCRE2 -> HIR Sanitizer & Trigram Planner
// ============================================================================

#[cfg(feature = "pcre2")]
mod pcre2_plan {
    use grep::regex::TrigramPlan;

    fn has_unescaped_uppercase_pcre2(pat: &str) -> bool {
        let mut chars = pat.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                chars.next();
            } else if c.is_uppercase() {
                return true;
            }
        }
        false
    }

    fn build_hir_trigram_plan(
        pat: &str,
        caseless: bool,
        no_unicode: bool,
    ) -> TrigramPlan {
        // Keep `.crlf(false)` here: `.crlf(true)` strips `\r` and `\n` from
        // character classes/alternations in `grep-regex`, which would falsely
        // narrow `(\n| )` or `\s` into non-newline whitespace and concatenate
        // cross-line trigrams. `.dot_matches_new_line(true)` keeps `.` as `[\s\S]`.
        grep::regex::RegexMatcherBuilder::new()
            .case_insensitive(caseless)
            .multi_line(true)
            .dot_matches_new_line(true)
            .unicode(!no_unicode)
            .dfa_size_limit(0)
            .size_limit(1 << 20)
            .build_trigram_plan(pat)
            .unwrap_or(TrigramPlan::All)
    }

    #[inline]
    fn push_pcre2_literal_char(
        ch: char,
        caseless_ucp: bool,
        out: &mut String,
    ) {
        match ch {
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\0' => out.push_str(r"\x00"),
            c if !c.is_ascii() && caseless_ucp => {
                out.push_str("(?:(?s-u:.+))")
            }
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']'
            | '{' | '}' | '^' | '$' => {
                out.push('\\');
                out.push(ch);
            }
            c => out.push(c),
        }
    }

    fn skip_pcre2_char_class(s: &str, start: usize) -> Option<(usize, bool)> {
        let b = s.as_bytes();
        let mut i = start + 1;
        let negated = b.get(i) == Some(&b'^');
        i += usize::from(negated);
        if b.get(i) == Some(&b']') {
            i += 1;
        }
        while i < b.len() {
            match b[i] {
                b'\\' => {
                    if b.get(i + 1) == Some(&b'Q') {
                        i = s[i + 2..]
                            .find(r"\E")
                            .map_or(b.len(), |p| i + 2 + p + 2);
                    } else {
                        i += 1 + s
                            .get(i + 1..)
                            .and_then(|r| r.chars().next())
                            .map_or(0, char::len_utf8);
                    }
                }
                b'[' if b.get(i + 1) == Some(&b':') => {
                    let rest = &s[i + 2..];
                    let body = rest.strip_prefix('^').unwrap_or(rest);
                    let name_len = body
                        .bytes()
                        .take_while(u8::is_ascii_alphabetic)
                        .count();
                    let name = &body[..name_len];
                    let is_pcre2_posix = matches!(
                        name,
                        "alnum"
                            | "alpha"
                            | "ascii"
                            | "blank"
                            | "cntrl"
                            | "digit"
                            | "graph"
                            | "lower"
                            | "print"
                            | "punct"
                            | "space"
                            | "upper"
                            | "word"
                            | "xdigit"
                    ) && body[name_len..]
                        .starts_with(":]");
                    if is_pcre2_posix {
                        i += 2
                            + usize::from(rest.starts_with('^'))
                            + name_len
                            + 2;
                    } else {
                        i += 1;
                    }
                }
                b']' => return Some((i + 1, negated)),
                _ => i += 1,
            }
        }
        None
    }

    fn find_group_close(s: &str, mut i: usize) -> Option<usize> {
        let b = s.as_bytes();
        let mut depth = 1usize;
        while i < b.len() {
            match b[i] {
                b'\\' => {
                    if b.get(i + 1) == Some(&b'Q') {
                        i = s[i + 2..]
                            .find(r"\E")
                            .map_or(b.len(), |p| i + 2 + p + 2);
                    } else {
                        i += 1 + s
                            .get(i + 1..)
                            .and_then(|r| r.chars().next())
                            .map_or(0, char::len_utf8);
                    }
                }
                b'[' => i = skip_pcre2_char_class(s, i)?.0,
                b'(' => {
                    if b.get(i + 1..i + 3) == Some(b"?#") {
                        i = s[i + 3..].find(')').map(|p| i + 3 + p + 1)?;
                    } else if b.get(i + 1..i + 3) == Some(b"?C") {
                        return None;
                    } else {
                        depth += 1;
                        i += 1;
                    }
                }
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                    i += 1;
                }
                _ => i += 1,
            }
        }
        None
    }

    enum Pcre2BraceQuant {
        Valid { end: usize, normalized: String },
        Bail,
        Literal,
    }

    fn parse_pcre2_brace_quant(b: &[u8], i: usize) -> Pcre2BraceQuant {
        let skip_ws = |mut k: usize| -> usize {
            while matches!(b.get(k), Some(b' ' | b'\t')) {
                k += 1;
            }
            k
        };
        let parse_rep = |digits: &[u8]| -> Option<u32> {
            std::str::from_utf8(digits)
                .ok()?
                .parse::<u32>()
                .ok()
                .filter(|&v| v <= 32_767)
        };

        let mut j = skip_ws(i + 1);
        let d0 = j;
        while b.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
        let min_digits = &b[d0..j];
        j = skip_ws(j);

        if !min_digits.is_empty() {
            if b.get(j) == Some(&b'}') {
                let Some(min_val) = parse_rep(min_digits) else {
                    return Pcre2BraceQuant::Bail;
                };
                return Pcre2BraceQuant::Valid {
                    end: j + 1,
                    normalized: format!("{{{min_val}}}"),
                };
            }
            if b.get(j) == Some(&b',') {
                j = skip_ws(j + 1);
                let d1 = j;
                while b.get(j).is_some_and(u8::is_ascii_digit) {
                    j += 1;
                }
                let max_digits = &b[d1..j];
                j = skip_ws(j);
                if b.get(j) == Some(&b'}') {
                    let Some(min_val) = parse_rep(min_digits) else {
                        return Pcre2BraceQuant::Bail;
                    };
                    if max_digits.is_empty() {
                        return Pcre2BraceQuant::Valid {
                            end: j + 1,
                            normalized: format!("{{{min_val},}}"),
                        };
                    }
                    let Some(max_val) =
                        parse_rep(max_digits).filter(|&v| v >= min_val)
                    else {
                        return Pcre2BraceQuant::Bail;
                    };
                    return Pcre2BraceQuant::Valid {
                        end: j + 1,
                        normalized: format!("{{{min_val},{max_val}}}"),
                    };
                }
            }
        } else if b.get(j) == Some(&b',') {
            j = skip_ws(j + 1);
            let d1 = j;
            while b.get(j).is_some_and(u8::is_ascii_digit) {
                j += 1;
            }
            let max_digits = &b[d1..j];
            j = skip_ws(j);
            if !max_digits.is_empty() && b.get(j) == Some(&b'}') {
                let Some(max_val) = parse_rep(max_digits) else {
                    return Pcre2BraceQuant::Bail;
                };
                return Pcre2BraceQuant::Valid {
                    end: j + 1,
                    normalized: format!("{{0,{max_val}}}"),
                };
            }
        }

        if let Some(close_rel) = b[i + 1..].iter().position(|&c| c == b'}') {
            let inner = &b[i + 1..i + 1 + close_rel];
            if !inner.is_empty()
                && inner.iter().all(|c| {
                    c.is_ascii_digit() || c.is_ascii_whitespace() || *c == b','
                })
            {
                return Pcre2BraceQuant::Bail;
            }
        }
        Pcre2BraceQuant::Literal
    }

    #[inline]
    fn skip_trailing_quant(
        b: &[u8],
        mut i: usize,
    ) -> Result<Option<usize>, ()> {
        loop {
            let rest = b.get(i..).unwrap_or_default();
            if rest.starts_with(b"\\E") {
                i += 2;
            } else if rest.starts_with(b"\\Q\\E") {
                i += 4;
            } else if rest.starts_with(b"(?#") {
                i += rest.iter().position(|&c| c == b')').ok_or(())? + 1;
            } else {
                break;
            }
        }
        let mut end = match b.get(i) {
            Some(b'*' | b'+' | b'?') => i + 1,
            Some(b'{') => match parse_pcre2_brace_quant(b, i) {
                Pcre2BraceQuant::Valid { end, .. } => end,
                Pcre2BraceQuant::Bail => return Err(()),
                Pcre2BraceQuant::Literal => return Ok(None),
            },
            _ => return Ok(None),
        };
        if matches!(b.get(end), Some(b'?' | b'+')) {
            end += 1;
        }
        Ok(Some(end))
    }

    #[inline]
    fn apply_inline_i_flag(mut ci: bool, opts: &str) -> bool {
        let mut neg = false;
        for b in opts.bytes() {
            match b {
                b'-' => neg = true,
                b'i' => ci = !neg,
                _ => {}
            }
        }
        ci
    }

    fn filter_inline_opts_for_hir(opts: &str) -> Option<String> {
        if opts.is_empty() {
            return None;
        }
        let mut neg = false;
        let (mut pos_out, mut neg_out) = (String::new(), String::new());
        for c in opts.bytes() {
            match c {
                b'-' => neg = true,
                b'i' | b'U' => {
                    let dst = if neg { &mut neg_out } else { &mut pos_out };
                    let ch = c as char;
                    if !dst.contains(ch) {
                        dst.push(ch);
                    }
                }
                // `multi_line(true)` and `dot_matches_new_line(true)` are always kept
                // enabled as conservative supersets; `J`/`n` do not affect matches.
                b'm' | b's' | b'J' | b'n' => {}
                // PCRE2 10.43+ ASCII class restrictions narrow Unicode `\d`/`\s`/`\w`;
                // keeping Unicode classes in HIR is a conservative superset.
                b'a' | b'D' | b'S' | b'W' | b'P' | b'T' if !neg => {}
                _ => return None,
            }
        }
        if !neg_out.is_empty() {
            pos_out.push('-');
            pos_out.push_str(&neg_out);
        }
        Some(pos_out)
    }

    fn sanitize_pcre2<'a>(
        pat: &'a str,
        outer_caseless: bool,
        no_unicode: bool,
        in_lookaround: bool,
        extra_file_clauses: &mut Vec<(&'a str, bool)>,
        saw_top_alt: &mut bool,
    ) -> Option<String> {
        let caseless_ucp_any = !no_unicode
            && (outer_caseless || (pat.contains("(?") && pat.contains('i')));
        let b = pat.as_bytes();
        let mut out = String::with_capacity(pat.len() + 16);
        let (mut i, mut depth, mut at_branch_start) = (0usize, 0usize, true);
        let mut cur_ci = outer_caseless;
        let mut ci_stack: Vec<bool> = Vec::new();
        while i < b.len() {
            let caseless_ucp = caseless_ucp_any || (!no_unicode && cur_ci);
            match b[i] {
                b'\\' => {
                    i += 1;
                    let ch = pat.get(i..)?.chars().next()?;
                    i += ch.len_utf8();
                    match ch {
                        'Q' => {
                            let lit_end = pat[i..]
                                .find(r"\E")
                                .map_or(b.len(), |p| i + p);
                            let lit = &pat[i..lit_end];
                            i = (lit_end + 2).min(b.len());
                            if !lit.is_empty() {
                                for lc in lit.chars() {
                                    push_pcre2_literal_char(
                                        lc,
                                        caseless_ucp,
                                        &mut out,
                                    );
                                }
                                at_branch_start = false;
                            }
                        }
                        'E' => {}
                        'A' | 'Z' | 'z' | 'G' | 'K' => out.push_str("(?:)"),
                        'b' | 'B' => {
                            if b.get(i) == Some(&b'{') {
                                return None;
                            }
                            out.push_str("(?:)");
                        }
                        'd' | 'D' | 'w' | 'W' | 's' | 'S' | 't' | 'n'
                        | 'r' | 'f' | 'a' => {
                            out.push('\\');
                            out.push(ch);
                            at_branch_start = false;
                        }
                        'e' => {
                            out.push_str(r"\x1b");
                            at_branch_start = false;
                        }
                        'c' => {
                            i += pat.get(i..)?.chars().next()?.len_utf8();
                            out.push_str("(?:(?s-u:.))");
                            at_branch_start = false;
                        }
                        'x' => {
                            if b.get(i) == Some(&b'{') {
                                let end = pat[i + 1..].find('}')?;
                                let v = u32::from_str_radix(
                                    pat[i + 1..i + 1 + end].trim(),
                                    16,
                                )
                                .ok()?;
                                i += end + 2;
                                if v <= 0x7f {
                                    out.push_str(&format!(r"\x{v:02x}"));
                                } else if !caseless_ucp
                                    && char::from_u32(v).is_some()
                                {
                                    out.push_str(&format!(r"\x{{{v:x}}}"));
                                } else {
                                    out.push_str("(?:(?s-u:.+))");
                                }
                            } else {
                                let n_hex = b[i..]
                                    .iter()
                                    .take(2)
                                    .take_while(|c| c.is_ascii_hexdigit())
                                    .count();
                                let v = if n_hex == 0 {
                                    0
                                } else {
                                    u8::from_str_radix(&pat[i..i + n_hex], 16)
                                        .ok()?
                                };
                                i += n_hex;
                                out.push_str(&format!(r"\x{v:02x}"));
                            }
                            at_branch_start = false;
                        }
                        '0'..='9' => {
                            let max_extra = if ch == '0' { 2 } else { 8 };
                            i += b[i..]
                                .iter()
                                .take(max_extra)
                                .take_while(|c| c.is_ascii_digit())
                                .count();
                            out.push_str("(?:(?s-u:.*))");
                            at_branch_start = false;
                        }
                        'o' if b.get(i) == Some(&b'{') => {
                            i = pat[i..].find('}').map(|p| i + p + 1)?;
                            out.push_str("(?:(?s-u:.*))");
                            at_branch_start = false;
                        }
                        'g' | 'k' => {
                            match b.get(i).copied() {
                                Some(open @ (b'{' | b'<' | b'\'')) => {
                                    let close = match open {
                                        b'{' => '}',
                                        b'<' => '>',
                                        _ => '\'',
                                    };
                                    i = pat[i + 1..]
                                        .find(close)
                                        .map(|p| i + 2 + p)?;
                                }
                                Some(b'+' | b'-') => {
                                    i += 1 + b[i + 1..]
                                        .iter()
                                        .take_while(|c| c.is_ascii_digit())
                                        .count();
                                }
                                Some(c) if c.is_ascii_digit() => {
                                    i += b[i..]
                                        .iter()
                                        .take_while(|d| d.is_ascii_digit())
                                        .count();
                                }
                                _ => return None,
                            }
                            out.push_str("(?:(?s-u:.*))");
                            at_branch_start = false;
                        }
                        'p' | 'P' => {
                            if b.get(i) == Some(&b'{') {
                                i = pat[i..].find('}').map(|p| i + p + 1)?;
                            } else {
                                i += pat.get(i..)?.chars().next()?.len_utf8();
                            }
                            out.push_str("(?:(?s-u:.+))");
                            at_branch_start = false;
                        }
                        'N' => {
                            if b.get(i) == Some(&b'{') {
                                let inner_start = i + 1;
                                if pat[inner_start..]
                                    .trim_start()
                                    .starts_with("U+")
                                {
                                    i = pat[i..]
                                        .find('}')
                                        .map(|p| i + p + 1)?;
                                    out.push_str("(?:(?s-u:.+))");
                                } else if !matches!(
                                    parse_pcre2_brace_quant(b, i),
                                    Pcre2BraceQuant::Literal
                                ) {
                                    out.push('.');
                                } else {
                                    return None;
                                }
                            } else {
                                out.push('.');
                            }
                            at_branch_start = false;
                        }
                        'h' | 'H' | 'v' | 'V' | 'R' | 'X' | 'O' => {
                            out.push_str("(?:(?s-u:.+))");
                            at_branch_start = false;
                        }
                        'C' => {
                            out.push_str("(?:(?s-u:.))");
                            at_branch_start = false;
                        }
                        other => {
                            push_pcre2_literal_char(
                                other,
                                caseless_ucp,
                                &mut out,
                            );
                            at_branch_start = false;
                        }
                    }
                }
                b'[' => {
                    let (end, negated) = skip_pcre2_char_class(pat, i)?;
                    let body = &pat[i + 1 + usize::from(negated)..end - 1];
                    let simple_ascii = !negated
                        && !body.is_empty()
                        && body.len() <= 16
                        && body.is_ascii()
                        && !body.contains(['\\', '['])
                        && !["&&", "--", "~~"]
                            .iter()
                            .any(|op| body.contains(op));
                    if simple_ascii {
                        out.push_str(&pat[i..end]);
                    } else {
                        out.push_str("(?:(?s-u:.+))");
                    }
                    i = end;
                    at_branch_start = false;
                }
                b'(' => {
                    if b.get(i + 1) == Some(&b'*') {
                        return None;
                    }
                    if b.get(i + 1) != Some(&b'?') {
                        ci_stack.push(cur_ci);
                        out.push('(');
                        depth += 1;
                        i += 1;
                        at_branch_start = true;
                        continue;
                    }
                    let rest = &pat[i + 2..];
                    if let Some(after_hash) = rest.strip_prefix('#') {
                        i += 3 + after_hash.find(')')? + 1;
                    } else if rest.starts_with(['>', '|', ':']) {
                        ci_stack.push(cur_ci);
                        out.push_str("(?:");
                        depth += 1;
                        i += 3;
                        at_branch_start = true;
                    } else if rest.starts_with("P<")
                        || (rest.starts_with('<')
                            && !rest.starts_with("<=")
                            && !rest.starts_with("<!"))
                        || rest.starts_with('\'')
                    {
                        let off = if rest.starts_with("P<") { 2 } else { 1 };
                        let close =
                            if rest.starts_with('\'') { '\'' } else { '>' };
                        let rel = rest[off..].find(close)?;
                        ci_stack.push(cur_ci);
                        out.push_str("(?:");
                        depth += 1;
                        i += 2 + off + rel + 1;
                        at_branch_start = true;
                    } else if rest.starts_with('=') || rest.starts_with("<=") {
                        let hdr = if rest.starts_with("<=") { 4 } else { 3 };
                        let is_lb = hdr == 4;
                        let close = find_group_close(pat, i + hdr)?;
                        let inner = &pat[i + hdr..close];
                        if let Some(after_q) =
                            skip_trailing_quant(b, close + 1).ok()?
                        {
                            out.push_str("(?:)");
                            i = after_q;
                        } else {
                            let next_b = b.get(close + 1).copied();
                            let at_match_end = depth == 0
                                && matches!(next_b, None | Some(b'|'));
                            let at_match_start = depth == 0 && at_branch_start;
                            if !in_lookaround
                                && ((is_lb && at_match_start)
                                    || (!is_lb && at_match_end))
                            {
                                let mut dummy_alt = false;
                                let san = sanitize_pcre2(
                                    inner,
                                    cur_ci,
                                    no_unicode,
                                    true,
                                    extra_file_clauses,
                                    &mut dummy_alt,
                                )?;
                                out.push_str("(?:");
                                out.push_str(&san);
                                out.push(')');
                                at_branch_start = false;
                            } else {
                                if !in_lookaround && depth == 0 {
                                    extra_file_clauses.push((
                                        inner,
                                        outer_caseless || cur_ci,
                                    ));
                                }
                                out.push_str("(?:)");
                            }
                            i = close + 1;
                        }
                    } else if rest.starts_with('!') || rest.starts_with("<!") {
                        let close = find_group_close(pat, i + 2)?;
                        i = skip_trailing_quant(b, close + 1)
                            .ok()?
                            .unwrap_or(close + 1);
                        out.push_str("(?:)");
                    } else if rest.starts_with('C') {
                        return None;
                    } else if rest.starts_with(['(', 'R', '0', '&', '+', '-'])
                        || rest.starts_with("P>")
                        || rest
                            .as_bytes()
                            .first()
                            .is_some_and(u8::is_ascii_digit)
                    {
                        i = find_group_close(pat, i + 2)? + 1;
                        out.push_str("(?:(?s-u:.*))");
                        at_branch_start = false;
                    } else {
                        let end_opt = rest.find([')', ':'])?;
                        let opts = &rest[..end_opt];
                        let clean = filter_inline_opts_for_hir(opts)?;
                        let term = rest.as_bytes()[end_opt];
                        if term == b')' {
                            cur_ci = apply_inline_i_flag(cur_ci, opts);
                            if !clean.is_empty() && clean != "-" {
                                out.push_str("(?");
                                out.push_str(&clean);
                                out.push(')');
                            }
                            i += 3 + end_opt;
                        } else {
                            ci_stack.push(cur_ci);
                            cur_ci = apply_inline_i_flag(cur_ci, opts);
                            out.push_str("(?");
                            if !clean.is_empty() && clean != "-" {
                                out.push_str(&clean);
                            }
                            out.push(':');
                            depth += 1;
                            i += 3 + end_opt;
                            at_branch_start = true;
                        }
                    }
                }
                b')' => {
                    depth = depth.checked_sub(1)?;
                    if let Some(prev_cur) = ci_stack.pop() {
                        cur_ci = prev_cur;
                    }
                    out.push(')');
                    i += 1;
                    at_branch_start = false;
                }
                b'|' => {
                    if depth == 0 {
                        *saw_top_alt = true;
                    }
                    out.push('|');
                    i += 1;
                    at_branch_start = true;
                }
                b'^' | b'$' => {
                    out.push(b[i] as char);
                    i += 1;
                }
                q @ (b'*' | b'+' | b'?') => {
                    out.push(q as char);
                    i += 1;
                    if b.get(i) == Some(&b'?') {
                        out.push('?');
                        i += 1;
                    } else if b.get(i) == Some(&b'+') {
                        i += 1;
                    }
                    at_branch_start = false;
                }
                b'{' => {
                    match parse_pcre2_brace_quant(b, i) {
                        Pcre2BraceQuant::Valid { end, normalized } => {
                            out.push_str(&normalized);
                            i = end;
                            if b.get(i) == Some(&b'?') {
                                out.push('?');
                                i += 1;
                            } else if b.get(i) == Some(&b'+') {
                                i += 1;
                            }
                        }
                        Pcre2BraceQuant::Bail => return None,
                        Pcre2BraceQuant::Literal => {
                            out.push_str(r"\{");
                            i += 1;
                        }
                    }
                    at_branch_start = false;
                }
                b'}' => {
                    out.push_str(r"\}");
                    i += 1;
                    at_branch_start = false;
                }
                _ => {
                    let ch = pat[i..].chars().next()?;
                    i += ch.len_utf8();
                    if !ch.is_ascii() && caseless_ucp {
                        out.push_str("(?:(?s-u:.+))");
                    } else {
                        out.push(ch);
                    }
                    at_branch_start = false;
                }
            }
        }
        (depth == 0).then_some(out)
    }

    fn pcre2_pattern_plan(
        raw_pat: &str,
        caseless: bool,
        mut no_unicode: bool,
        fixed: bool,
    ) -> TrigramPlan {
        if fixed {
            let caseless_ucp = caseless && !no_unicode;
            if !caseless_ucp || raw_pat.is_ascii() {
                return grep::regex::RegexMatcherBuilder::new()
                    .fixed_strings(true)
                    .case_insensitive(caseless)
                    .unicode(!no_unicode)
                    .dfa_size_limit(0)
                    .build(raw_pat)
                    .map(|m| m.trigram_plan().clone())
                    .unwrap_or(TrigramPlan::All);
            }
            let parts: Vec<TrigramPlan> = raw_pat
                .split(|c: char| {
                    !c.is_ascii() || matches!(c, '\r' | '\n' | '\0')
                })
                .filter(|s| s.len() >= 3)
                .map(|s| {
                    grep::regex::RegexMatcherBuilder::new()
                        .fixed_strings(true)
                        .case_insensitive(true)
                        .unicode(true)
                        .dfa_size_limit(0)
                        .build(s)
                        .map(|m| m.trigram_plan().clone())
                        .unwrap_or(TrigramPlan::All)
                })
                .filter(TrigramPlan::is_selective)
                .collect();
            return TrigramPlan::file_and(parts);
        }

        let mut pat = raw_pat;
        while let Some(rest) = pat.strip_prefix("(*") {
            let Some(end) = rest.find(')') else { return TrigramPlan::All };
            let verb = &rest[..end];
            if matches!(verb, "UTF" | "UTF8" | "UCP") {
                no_unicode = false;
            } else if !matches!(
                verb,
                "NO_JIT"
                    | "NO_START_OPT"
                    | "NO_AUTO_POSSESS"
                    | "NO_DOTSTAR_ANCHOR"
            ) && !verb.starts_with("LIMIT_")
            {
                return TrigramPlan::All;
            }
            pat = &rest[end + 1..];
        }

        let (mut extra_clauses, mut saw_top_alt) = (Vec::new(), false);
        let Some(sanitized) = sanitize_pcre2(
            pat,
            caseless,
            no_unicode,
            false,
            &mut extra_clauses,
            &mut saw_top_alt,
        ) else {
            return TrigramPlan::All;
        };
        let main_plan =
            build_hir_trigram_plan(&sanitized, caseless, no_unicode);
        if saw_top_alt || extra_clauses.is_empty() {
            return main_plan;
        }
        let mut clauses = vec![main_plan];
        for (extra, extra_ci) in extra_clauses {
            let (mut sub_extra, mut sub_alt) = (Vec::new(), false);
            if let Some(san_ex) = sanitize_pcre2(
                extra,
                extra_ci,
                no_unicode,
                true,
                &mut sub_extra,
                &mut sub_alt,
            ) {
                let p = build_hir_trigram_plan(&san_ex, extra_ci, no_unicode);
                if p.is_selective() {
                    clauses.push(p);
                }
            }
        }
        TrigramPlan::file_and(clauses)
    }

    pub(in crate::trigram_index) fn extract_pcre2_trigram_plan(
        pats: &[String],
        fixed: bool,
        ci: bool,
        csmart: bool,
        no_uni: bool,
    ) -> TrigramPlan {
        if pats.is_empty() || pats.len() > 32 {
            return TrigramPlan::All;
        }
        let mut branches = Vec::with_capacity(pats.len());
        for pat in pats {
            let caseless = ci
                || (csmart
                    && !if fixed {
                        pat.chars().any(char::is_uppercase)
                    } else {
                        has_unescaped_uppercase_pcre2(pat)
                    });
            let p = pcre2_pattern_plan(pat, caseless, no_uni, fixed);
            if !p.is_selective() {
                return TrigramPlan::All;
            }
            branches.push(p);
        }
        TrigramPlan::or(branches)
    }
}

#[cfg(feature = "pcre2")]
pub(super) use self::pcre2_plan::extract_pcre2_trigram_plan;

// ============================================================================
// Set Evaluation (`EvalSet` — unified chunk & file plan evaluation)
// ============================================================================

pub(super) enum EvalSet {
    All,
    Bits(Vec<u64>),
    Sparse(Vec<u32>),
}

#[inline]
fn eval_set_is_empty(s: &EvalSet) -> bool {
    match s {
        EvalSet::All => false,
        EvalSet::Bits(b) => {
            let mut chunks = b.chunks_exact(4);
            for c in &mut chunks {
                if (c[0] | c[1] | c[2] | c[3]) != 0 {
                    return false;
                }
            }
            chunks.remainder().iter().all(|&w| w == 0)
        }
        EvalSet::Sparse(v) => v.is_empty(),
    }
}

fn intersect_eval_sets(
    a: EvalSet,
    b: EvalSet,
    spare_ids: &mut Vec<u32>,
) -> EvalSet {
    match (a, b) {
        (EvalSet::All, other) | (other, EvalSet::All) => other,
        (EvalSet::Bits(mut ba), EvalSet::Bits(bb)) => {
            let min_len = ba.len().min(bb.len());
            let (mut ac, mut bc) = (
                ba[..min_len].chunks_exact_mut(4),
                bb[..min_len].chunks_exact(4),
            );
            for (a4, b4) in (&mut ac).zip(&mut bc) {
                a4[0] &= b4[0];
                a4[1] &= b4[1];
                a4[2] &= b4[2];
                a4[3] &= b4[3];
            }
            for (wa, &wb) in ac.into_remainder().iter_mut().zip(bc.remainder())
            {
                *wa &= wb;
            }
            ba.truncate(min_len);
            EvalSet::Bits(ba)
        }
        (EvalSet::Sparse(mut sp), EvalSet::Bits(bits))
        | (EvalSet::Bits(bits), EvalSet::Sparse(mut sp)) => {
            sp.retain(|&id| {
                let w = (id as usize) >> 6;
                w < bits.len() && (bits[w] & (1u64 << (id & 63))) != 0
            });
            EvalSet::Sparse(sp)
        }
        (EvalSet::Sparse(mut sa), EvalSet::Sparse(mut sb)) => {
            if sa.len() > sb.len() {
                std::mem::swap(&mut sa, &mut sb);
            }
            let mut j = 0usize;
            let n = sb.len();
            if n > sa.len().saturating_mul(8) && n > 64 {
                // Exponential galloping search stays L1-cache-local instead of jumping to mid-slice.
                sa.retain(|&x| {
                    if j >= n {
                        return false;
                    }
                    if sb[j] >= x {
                        if sb[j] == x {
                            j += 1;
                            return true;
                        }
                        return false;
                    }
                    let mut step = 1usize;
                    let mut hi = j + 1;
                    while hi < n && sb[hi] < x {
                        j = hi;
                        step <<= 1;
                        hi = j.saturating_add(step).min(n);
                    }
                    if hi < n && sb[hi] == x {
                        j = hi + 1;
                        return true;
                    }
                    match sb[j..hi].binary_search(&x) {
                        Ok(k) => {
                            j += k + 1;
                            true
                        }
                        Err(k) => {
                            j += k;
                            false
                        }
                    }
                });
            } else {
                // Similar-density sorted lists: branch-light two-pointer scan.
                sa.retain(|&x| {
                    while j < n && sb[j] < x {
                        j += 1;
                    }
                    if j < n && sb[j] == x {
                        j += 1;
                        true
                    } else {
                        false
                    }
                });
            }
            if sb.capacity() > spare_ids.capacity() {
                sb.clear();
                *spare_ids = sb;
            }
            EvalSet::Sparse(sa)
        }
    }
}

/// Sets each in-range id of `ids` in `bits` (ids beyond `bits` are ignored).
fn or_sparse_into(bits: &mut [u64], ids: &[u32]) {
    for &id in ids {
        if let Some(w) = bits.get_mut((id as usize) >> 6) {
            *w |= 1u64 << (id & 63);
        }
    }
}

fn sparse_to_bits(v: &[u32], num_words: usize) -> Vec<u64> {
    let mut b = vec![0u64; num_words];
    or_sparse_into(&mut b, v);
    b
}

fn union_eval_sets(a: EvalSet, b: EvalSet, num_words: usize) -> EvalSet {
    match (a, b) {
        (EvalSet::All, _) | (_, EvalSet::All) => EvalSet::All,
        (EvalSet::Bits(mut ba), EvalSet::Bits(bb)) => {
            if ba.len() < bb.len() {
                ba.resize(bb.len(), 0);
            }
            let (mut ac, mut bc) =
                (ba[..bb.len()].chunks_exact_mut(4), bb.chunks_exact(4));
            for (a4, b4) in (&mut ac).zip(&mut bc) {
                a4[0] |= b4[0];
                a4[1] |= b4[1];
                a4[2] |= b4[2];
                a4[3] |= b4[3];
            }
            for (wa, &wb) in ac.into_remainder().iter_mut().zip(bc.remainder())
            {
                *wa |= wb;
            }
            EvalSet::Bits(ba)
        }
        (EvalSet::Bits(mut bits), EvalSet::Sparse(sp))
        | (EvalSet::Sparse(sp), EvalSet::Bits(mut bits)) => {
            if bits.len() < num_words {
                bits.resize(num_words, 0);
            }
            or_sparse_into(&mut bits, &sp);
            EvalSet::Bits(bits)
        }
        (EvalSet::Sparse(sa), EvalSet::Sparse(sb)) => {
            if sa.len() + sb.len() <= num_words * 2 {
                let mut out = Vec::with_capacity(sa.len() + sb.len());
                let (mut i, mut j) = (0usize, 0usize);
                while i < sa.len() && j < sb.len() {
                    match sa[i].cmp(&sb[j]) {
                        std::cmp::Ordering::Less => {
                            out.push(sa[i]);
                            i += 1;
                        }
                        std::cmp::Ordering::Greater => {
                            out.push(sb[j]);
                            j += 1;
                        }
                        std::cmp::Ordering::Equal => {
                            out.push(sa[i]);
                            i += 1;
                            j += 1;
                        }
                    }
                }
                out.extend_from_slice(&sa[i..]);
                out.extend_from_slice(&sb[j..]);
                EvalSet::Sparse(out)
            } else {
                let mut bits = sparse_to_bits(&sa, num_words);
                or_sparse_into(&mut bits, &sb);
                EvalSet::Bits(bits)
            }
        }
    }
}

#[derive(Default)]
pub(super) struct EvalScratch {
    raw_buf: Vec<u8>,
    spare_ids: Vec<u32>,
}

impl EvalScratch {
    /// Bounds persistent daemon scratch memory on huge monorepos. Returns whether it freed any.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn trim(&mut self) -> bool {
        let (raw, ids) = (
            self.raw_buf.capacity() > 256 * 1024,
            self.spare_ids.capacity() > 65_536,
        );
        if raw {
            self.raw_buf = Vec::new();
        }
        if ids {
            self.spare_ids = Vec::new();
        }
        raw || ids
    }
}

impl LoadedIndex {
    fn decode_tri_set(
        &self,
        tri: [u8; 3],
        scratch: &mut EvalScratch,
    ) -> Option<EvalSet> {
        let num_chunks = self.hdr.num_chunks as usize;
        let num_words = num_chunks.div_ceil(64);
        if num_chunks == 0 {
            return Some(EvalSet::Sparse(Vec::new()));
        }
        let Some((entry_idx, entry)) = self.lookup_tri_entry(pack_tri(tri))?
        else {
            return Some(EvalSet::Sparse(Vec::new()));
        };
        if !entry.is_valid(self.hdr.num_chunks) {
            return None;
        }
        if entry.is_elided() {
            return (self.read_tri_csum(entry_idx)? == 0)
                .then_some(EvalSet::All);
        }
        let byte_len = entry.post_len as usize;
        let end_rel =
            (entry.post_offset as u64).checked_add(byte_len as u64)?;
        if end_rel > self.hdr.postings_len {
            return None;
        }
        let abs_off =
            self.postings_base.checked_add(entry.post_offset as u64)?;
        if abs_off.checked_add(byte_len as u64)? > self.file_len {
            return None;
        }
        let expected_csum = self.read_tri_csum(entry_idx)?;

        scratch.raw_buf.resize(byte_len, 0);
        if zidx_vfs::read_at_full(
            &self.idx_file,
            &mut scratch.raw_buf,
            abs_off,
        )
        .ok()?
            != byte_len
        {
            return None;
        }
        if compute_posting_csum32(entry.tri, &scratch.raw_buf) != expected_csum
        {
            return None;
        }
        let df = entry.doc_freq as usize;
        if df <= num_words.saturating_mul(2).max(64) {
            let mut out = std::mem::take(&mut scratch.spare_ids);
            out.clear();
            if !decode_posting_nibrle_checked(
                &scratch.raw_buf,
                &mut out,
                df,
                num_chunks,
            ) || out.len() != df
            {
                return None;
            }
            Some(EvalSet::Sparse(out))
        } else {
            let mut bits = vec![0u64; num_words];
            decode_nibrle_to_bits(&scratch.raw_buf, df, num_chunks, &mut bits)
                .then_some(EvalSet::Bits(bits))
        }
    }

    fn estimated_posting_cost(
        &self,
        plan: &TrigramPlan,
    ) -> Option<(usize, usize)> {
        let all_chunks = self.hdr.num_chunks as usize;
        Some(match plan {
            TrigramPlan::All => (all_chunks, usize::MAX),
            TrigramPlan::Tri(t) => {
                match self.lookup_tri_entry(pack_tri(*t))? {
                    Some((_, e)) if !e.is_valid(self.hdr.num_chunks) => {
                        return None;
                    }
                    Some((_, e)) if e.is_elided() => (all_chunks, usize::MAX),
                    Some((_, e)) => (e.doc_freq as usize, e.post_len as usize),
                    None => (0, 0),
                }
            }
            TrigramPlan::And(ch) | TrigramPlan::FileAnd(ch) => {
                let mut best = (all_chunks, usize::MAX);
                for c in ch {
                    let cost = self.estimated_posting_cost(c)?;
                    if cost.0 == 0 {
                        return Some((0, 0));
                    }
                    if cost < best {
                        best = cost;
                    }
                }
                best
            }
            TrigramPlan::Or(ch) => {
                let (mut sum_df, mut sum_bytes) = (0usize, 0usize);
                for c in ch {
                    let (df, bytes) = self.estimated_posting_cost(c)?;
                    sum_df = sum_df.saturating_add(df);
                    sum_bytes = sum_bytes.saturating_add(bytes);
                }
                (sum_df.min(all_chunks), sum_bytes)
            }
        })
    }

    fn rank_conjunction<'a>(
        &self,
        children: &'a [TrigramPlan],
    ) -> Option<Vec<(usize, &'a TrigramPlan)>> {
        let mut ranked = Vec::with_capacity(children.len());
        for c in children {
            let cost = self.estimated_posting_cost(c)?;
            if cost.0 == 0 {
                return Some(Vec::new());
            }
            ranked.push((cost, c));
        }
        ranked.sort_by_key(|&(cost, _)| cost);
        Some(ranked.into_iter().map(|((df, _), c)| (df, c)).collect())
    }

    /// Shared `And`/`FileAnd` (cheapest child first, stop once empty or saturated) and `Or`
    /// (stop once `All`) evaluation over `children`, each evaluated with `eval`.
    fn eval_combinator(
        &self,
        children: &[TrigramPlan],
        is_or: bool,
        num_words: usize,
        scratch: &mut EvalScratch,
        mut eval: impl FnMut(&TrigramPlan, &mut EvalScratch) -> Option<EvalSet>,
    ) -> Option<EvalSet> {
        if children.is_empty() {
            return Some(EvalSet::All);
        }
        if is_or {
            let mut it = children.iter();
            let mut acc = eval(it.next()?, scratch)?;
            for c in it {
                if matches!(acc, EvalSet::All) {
                    break;
                }
                let nxt = eval(c, scratch)?;
                acc = union_eval_sets(acc, nxt, num_words);
            }
            return Some(acc);
        }
        let ranked = self.rank_conjunction(children)?;
        if ranked.is_empty() {
            return Some(EvalSet::Sparse(Vec::new()));
        }
        let all_chunks = self.hdr.num_chunks as usize;
        let mut acc = EvalSet::All;
        for (idx_i, (df, c)) in ranked.into_iter().enumerate() {
            if idx_i >= 1
                && df == all_chunks
                && matches!(c, TrigramPlan::Tri(_))
                && !matches!(acc, EvalSet::All)
            {
                break;
            }
            if idx_i >= 2
                && df >= 256
                && matches!(acc, EvalSet::Sparse(ref s) if s.len() <= 2)
            {
                break;
            }
            let nxt = eval(c, scratch)?;
            acc = intersect_eval_sets(acc, nxt, &mut scratch.spare_ids);
            if eval_set_is_empty(&acc) {
                break;
            }
        }
        Some(acc)
    }

    fn eval_chunk_plan_inner(
        &self,
        plan: &TrigramPlan,
        num_words: usize,
        scratch: &mut EvalScratch,
    ) -> Option<EvalSet> {
        match plan {
            TrigramPlan::All | TrigramPlan::FileAnd(_) => Some(EvalSet::All),
            TrigramPlan::Tri(t) => self.decode_tri_set(*t, scratch),
            TrigramPlan::And(children) | TrigramPlan::Or(children) => self
                .eval_combinator(
                    children,
                    matches!(plan, TrigramPlan::Or(_)),
                    num_words,
                    scratch,
                    |c, sc| self.eval_chunk_plan_inner(c, num_words, sc),
                ),
        }
    }

    fn chunk_set_to_file_set(
        &self,
        es: EvalSet,
        num_files: usize,
        num_words: usize,
        identity_chunks: bool,
    ) -> Option<EvalSet> {
        match es {
            EvalSet::All => Some(EvalSet::All),
            EvalSet::Sparse(mut cids) if identity_chunks => {
                if cids.iter().any(|&c| (c as usize) >= num_files) {
                    return None;
                }
                cids.dedup();
                Some(EvalSet::Sparse(cids))
            }
            EvalSet::Sparse(cids) if cids.len() <= 64 => {
                let mut fids = Vec::with_capacity(cids.len());
                for cid in cids {
                    let (start, cnt) =
                        unpack_chunk_span(self.read_chunk_span(cid as usize)?);
                    let end =
                        start.checked_add(cnt).filter(|&e| e <= num_files)?;
                    fids.extend(start as u32..end as u32);
                }
                fids.sort_unstable();
                fids.dedup();
                Some(EvalSet::Sparse(fids))
            }
            EvalSet::Bits(mut cbits) if identity_chunks => {
                cbits.resize(num_words, 0);
                let rem = num_files & 63;
                if rem != 0
                    && let Some(last) = cbits.last_mut()
                {
                    *last &= (1u64 << rem) - 1;
                }
                Some(EvalSet::Bits(cbits))
            }
            EvalSet::Bits(cbits) => {
                let (c2f, mut fbits) =
                    (self.try_chunk_to_file()?, vec![0u64; num_words]);
                for (w_idx, &word) in cbits.iter().enumerate() {
                    let mut m = word;
                    while m != 0 {
                        let packed = *c2f
                            .get(w_idx * 64 + m.trailing_zeros() as usize)?;
                        mark_chunk_span_bits(packed, num_files, &mut fbits)
                            .then_some(())?;
                        m &= m - 1;
                    }
                }
                Some(EvalSet::Bits(fbits))
            }
            EvalSet::Sparse(cids) => {
                let (c2f, mut fbits) =
                    (self.try_chunk_to_file()?, vec![0u64; num_words]);
                for cid in cids {
                    mark_chunk_span_bits(
                        *c2f.get(cid as usize)?,
                        num_files,
                        &mut fbits,
                    )
                    .then_some(())?;
                }
                Some(EvalSet::Bits(fbits))
            }
        }
    }

    /// Evaluates `plan` directly to a file-level `EvalSet` (supporting `FileAnd` while keeping
    /// selective sparse queries in `EvalSet::Sparse` without faulting `chunk_to_file`).
    pub(super) fn eval_plan_files(
        &self,
        plan: &TrigramPlan,
        num_files: usize,
        num_words: usize,
        identity_chunks: bool,
    ) -> Option<EvalSet> {
        let mut scratch = EvalScratch::default();
        self.eval_plan_files_in(
            plan,
            num_files,
            num_words,
            identity_chunks,
            &mut scratch,
        )
    }

    pub(super) fn eval_plan_files_in(
        &self,
        plan: &TrigramPlan,
        num_files: usize,
        num_words: usize,
        identity_chunks: bool,
        scratch: &mut EvalScratch,
    ) -> Option<EvalSet> {
        if !plan.is_selective() {
            return Some(EvalSet::All);
        }
        if !plan.has_file_and() {
            let chunk_words = (self.hdr.num_chunks as usize).div_ceil(64);
            let cs = self.eval_chunk_plan_inner(plan, chunk_words, scratch)?;
            return self.chunk_set_to_file_set(
                cs,
                num_files,
                num_words,
                identity_chunks,
            );
        }
        match plan {
            TrigramPlan::All | TrigramPlan::Tri(_) => Some(EvalSet::All),
            TrigramPlan::And(children)
            | TrigramPlan::FileAnd(children)
            | TrigramPlan::Or(children) => self.eval_combinator(
                children,
                matches!(plan, TrigramPlan::Or(_)),
                num_words,
                scratch,
                |c, sc| {
                    self.eval_plan_files_in(
                        c,
                        num_files,
                        num_words,
                        identity_chunks,
                        sc,
                    )
                },
            ),
        }
    }

    pub(super) fn eval_plan_file_bits(
        &self,
        plan: &TrigramPlan,
        num_files: usize,
        num_words: usize,
        identity_chunks: bool,
        allow_all: bool,
    ) -> Option<(Vec<u64>, bool)> {
        match self.eval_plan_files(
            plan,
            num_files,
            num_words,
            identity_chunks,
        )? {
            EvalSet::All if allow_all => {
                let mut bits = vec![!0u64; num_words];
                let rem = num_files & 63;
                if rem != 0
                    && let Some(last) = bits.last_mut()
                {
                    *last &= (1u64 << rem) - 1;
                }
                Some((bits, true))
            }
            EvalSet::All => None,
            EvalSet::Bits(b) => Some((b, false)),
            EvalSet::Sparse(sp) => {
                Some((sparse_to_bits(&sp, num_words), false))
            }
        }
    }
}

#[cfg(test)]
mod eval_set_tests {
    use std::collections::BTreeSet;

    use super::{
        EvalSet, intersect_eval_sets, sparse_to_bits, union_eval_sets,
    };

    /// 12,000 seeded draws over list-length ratios, id strides, and overlaps, checked against
    /// `BTreeSet` in every `Sparse`/`Bits` representation. Half of the needles sit at gallop
    /// landing offsets (`1, 3, 7, 15, ...` past the previous hit, and one either side), which is
    /// where an off-by-one in the probe window silently drops ids.
    #[test]
    fn set_algebra_matches_btreeset_on_seeded_random_lists() {
        const ROUNDS: usize = 12_000;
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut below = |n: usize| -> usize {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 16) as usize % n.max(1)
        };
        let ids = |s: EvalSet| -> Vec<u32> {
            match s {
                EvalSet::All => panic!("finite operands never yield All"),
                EvalSet::Sparse(v) => v,
                EvalSet::Bits(b) => (0..b.len() as u32 * 64)
                    .filter(|&i| b[i as usize / 64] >> (i % 64) & 1 == 1)
                    .collect(),
            }
        };
        let (mut spare, mut galloped, mut hits) = (Vec::new(), 0usize, 0usize);
        for round in 0..ROUNDS {
            // Straddles the `n > 64` and `n > 8 * short` switches to the galloping search.
            let long_len =
                [below(4), 60 + below(10), below(300), 300 + below(1_500)]
                    [below(4)];
            let short_len = [
                below(3),
                long_len / 8 + below(3),
                below(long_len + 1),
                long_len / 64,
            ][below(4)];
            let stride = 1 + below(6);
            let mut long = Vec::with_capacity(long_len);
            let mut next = below(5) as u32;
            for _ in 0..long_len {
                long.push(next);
                next += 1 + below(stride) as u32;
            }
            let mut short = BTreeSet::new();
            let mut at = 0usize;
            for _ in 0..short_len {
                if below(2) == 0 && at < long.len() {
                    at = (at + (1usize << below(11)) + below(3))
                        .saturating_sub(2)
                        .min(long.len());
                    short.insert(long.get(at).copied().unwrap_or(next));
                } else {
                    short.insert(below(next as usize + 3) as u32);
                }
            }
            if below(4) == 0 {
                short.extend(
                    long.first().into_iter().chain(long.last()).copied(),
                );
            }
            let long_set: BTreeSet<u32> = long.iter().copied().collect();
            let short: Vec<u32> = short.into_iter().collect();
            galloped +=
                usize::from(long.len() > 64 && long.len() > short.len() * 8);

            let both: Vec<u32> = short
                .iter()
                .copied()
                .filter(|x| long_set.contains(x))
                .collect();
            let either: Vec<u32> = long_set
                .iter()
                .copied()
                .chain(short.iter().copied())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            hits += both.len();
            let words = (next as usize + 3).div_ceil(64);
            let ctx =
                || format!("round {round}: short {short:?} long {long:?}");
            let set = |v: &[u32], bits: bool| {
                if bits {
                    EvalSet::Bits(sparse_to_bits(v, words))
                } else {
                    EvalSet::Sparse(v.to_vec())
                }
            };
            let (a, b) =
                (set(&short, round & 1 != 0), set(&long, round & 2 != 0));
            let (a, b) = if round & 4 != 0 { (b, a) } else { (a, b) };
            if round & 8 != 0 {
                assert_eq!(
                    ids(intersect_eval_sets(a, b, &mut spare)),
                    both,
                    "intersect, {}",
                    ctx()
                );
            } else {
                assert_eq!(
                    ids(union_eval_sets(a, b, words)),
                    either,
                    "union, {}",
                    ctx()
                );
            }
            assert_eq!(
                ids(intersect_eval_sets(
                    set(&short, false),
                    set(&long, false),
                    &mut spare
                )),
                both,
                "{}",
                ctx()
            );
        }
        assert!(
            galloped > ROUNDS / 4 && hits > ROUNDS,
            "weak draws: {galloped} galloped, {hits} hits"
        );
    }

    #[test]
    fn sparse_gallop_and_merge_match_exact_intersection() {
        // Exercises the galloping path (n > sa.len() * 8 && n > 64) including exact
        // exponential-probe landing indices (1, 3, 7, 15, 31, 63, 127, 255) and misses.
        let sb: Vec<u32> = (0u32..512).map(|i| i * 2 + 1).collect();
        let sa: Vec<u32> = vec![
            1,    // idx 0 (exact sb[j])
            3,    // idx 1 (exact gallop hi = j + 1)
            6,    // miss between idx 2 and 3
            7,    // idx 3 (exact gallop hi)
            15,   // idx 7 (exact gallop hi)
            31,   // idx 15 (exact gallop hi)
            63,   // idx 31 (exact gallop hi)
            127,  // idx 63 (exact gallop hi)
            255,  // idx 127 (exact gallop hi)
            511,  // idx 255 (exact gallop hi)
            1023, // last element (idx 511)
            2000, // beyond end
        ];
        let mut spare = Vec::new();
        let res = intersect_eval_sets(
            EvalSet::Sparse(sa.clone()),
            EvalSet::Sparse(sb.clone()),
            &mut spare,
        );
        let EvalSet::Sparse(got) = res else {
            panic!("expected sparse result")
        };
        let expected: Vec<u32> =
            sa.into_iter().filter(|x| sb.binary_search(x).is_ok()).collect();
        assert_eq!(got, expected);

        // Also test similar-density two-pointer merge path.
        let a2: Vec<u32> = (0u32..100).map(|i| i * 3).collect();
        let b2: Vec<u32> = (0u32..100).map(|i| i * 5).collect();
        let EvalSet::Sparse(got2) = intersect_eval_sets(
            EvalSet::Sparse(a2.clone()),
            EvalSet::Sparse(b2.clone()),
            &mut spare,
        ) else {
            panic!("expected sparse result");
        };
        let exp2: Vec<u32> =
            a2.into_iter().filter(|x| b2.binary_search(x).is_ok()).collect();
        assert_eq!(got2, exp2);
    }

    #[test]
    fn zidx_rel_rejects_windows_separators_and_drive_colons() {
        for ok in ["src", "src/lib.rs", "a/b/c.txt"] {
            assert!(super::is_clean_zidx_rel(ok), "expected clean: {ok:?}");
        }
        #[cfg(not(windows))]
        for unix_ok in [
            "logs:2024/.ignore",
            "2026-01-02T12:00:00Z/a.txt",
            r"foo\bar/.gitignore",
        ] {
            assert!(
                super::is_clean_zidx_rel(unix_ok),
                "expected clean on Unix: {unix_ok:?}"
            );
        }
        #[cfg(windows)]
        for win_bad in
            ["src\\lib.rs", "\\abs", "C:foo", "C:/foo", "dir/file:stream"]
        {
            assert!(
                !super::is_clean_zidx_rel(win_bad),
                "expected rejected on Windows: {win_bad:?}"
            );
        }
        for bad in ["", "../up", "/abs", "a//b", "a/./b", "a/\0/b"] {
            assert!(
                !super::is_clean_zidx_rel(bad),
                "expected rejected: {bad:?}"
            );
        }
    }

    #[cfg(feature = "pcre2")]
    #[test]
    fn pcre2_trigram_rewriter_handles_brace_escapes_and_pseudo_posix() {
        let plan = |p: &str| {
            super::extract_pcre2_trigram_plan(
                &[p.to_owned()],
                false,
                false,
                false,
                false,
            )
        };
        // Invalid `\b{foo}` must bail (`!is_selective()`, i.e. `TrigramPlan::All`) rather than matching `abcdef`.
        assert!(!plan(r"abc\b{foo}def").is_selective());
        // `\N{NAME}` bails, while `\N{U+0041}needle` and quantified `\N{0,3}needle` extract `"needle"` trigrams!
        assert!(!plan(r"\N{LATIN CAPITAL LETTER A}needle").is_selective());
        assert!(plan(r"\N{U+0041}needle").is_selective());
        assert!(plan(r"\N{0,3}needle").is_selective());
        // `[[:a]ab|:]needle` closes the bracket at `]` after `:a`, so `|` splits `.+ab` (2 bytes, non-selective)
        // from `:]needle`, whereas valid `[[:alpha:]ab|:]needle` stays a single bracket followed by `needle`!
        assert!(!plan(r"[[:a]ab|:]needle").is_selective());
        assert!(plan(r"[[:alpha:]ab|:]needle").is_selective());
        // `(?#...)` with `)` inside and `(?C...)` callout:
        assert!(plan(r"(?#comment)needle").is_selective());
        assert!(!plan(r"(?C1)needle").is_selective());
    }
}
