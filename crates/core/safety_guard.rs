/*!
Workstation safety guards for `ZenGrep` (`zrg`).

Prevents accidental unbounded recursive crawls across OS, home, and cache roots
(`/`, `$HOME`, `$HOME/.cache`, `/Users`, `/Volumes`, `/run/media/$USER`, etc., plus any
`ZRG_EXTRA_UMBRELLA_DIRS`) and rejects RAM `tmpfs` (`/tmp`, `/dev/shm`, `/run/user`) cache paths.
*/

use std::{
    fs,
    path::{Path, PathBuf},
    sync::OnceLock,
};

use crate::proc_shared::lexical_clean;

/// `statfs` types of network and FUSE filesystems. The kernel raises inotify events only for changes
/// made through this machine's own mount, so a watcher here would miss edits made on the far side.
#[cfg(target_os = "linux")]
const REMOTE_FS_MAGICS: &[u32] = &[
    0x0000_6969, // NFS
    0x0000_517B, // SMB
    0xFE53_4D42, // SMB2
    0xFF53_4D42, // CIFS
    0x6573_5546, // FUSE
    0x6573_5543, // FUSE control
    0x0102_1997, // 9P
    0x00C3_6400, // Ceph
    0x0BD0_0BD0, // Lustre
    0x5346_414F, // AFS
    0x7461_636F, // OCFS2
    0x0116_1970, // GFS2
];

/// Whether files on the filesystem behind `fd` can change without inotify noticing. Also `true`
/// when the filesystem cannot be identified.
#[cfg(target_os = "linux")]
pub(crate) fn hides_remote_changes(fd: libc::c_int) -> bool {
    let mut st = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `st` is only read once `fstatfs` has filled it.
    unsafe {
        libc::fstatfs(fd, st.as_mut_ptr()) != 0
            || is_remote_fs_magic(st.assume_init_ref().f_type as u32)
    }
}

#[cfg(target_os = "linux")]
fn is_remote_fs_magic(magic: u32) -> bool {
    REMOTE_FS_MAGICS.contains(&magic)
}

/// Whether files on the macOS filesystem behind `fd` can change without `FSEvents` noticing
/// (non-local network shares or virtual/FUSE mounts), or when `fstatfs` fails.
#[cfg(target_os = "macos")]
pub(crate) fn hides_remote_changes(fd: libc::c_int) -> bool {
    let mut st = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(fd, st.as_mut_ptr()) } != 0 {
        return true;
    }
    let st = unsafe { st.assume_init_ref() };
    if (st.f_flags & (libc::MNT_LOCAL as u32)) == 0 {
        return true;
    }
    let fs_name = unsafe {
        std::ffi::CStr::from_ptr(st.f_fstypename.as_ptr()).to_bytes()
    };
    matches!(
        fs_name,
        b"nfs"
            | b"smbfs"
            | b"afpfs"
            | b"webdav"
            | b"cifs"
            | b"ftp"
            | b"9p"
            | b"virtiofs"
            | b"fskit"
            | b"fusefs"
    ) || fs_name.starts_with(b"osxfuse")
        || fs_name.starts_with(b"macfuse")
        || fs_name.starts_with(b"fuse")
}

const STATIC_UMBRELLA_DIRS: &[&str] = &[
    "/",
    "/dev",
    "/home",
    "/proc",
    "/sys",
    "/Users",
    "/Volumes",
    "/media",
    "/mnt",
    "/run",
    "/run/media",
    r"C:\",
    r"D:\",
    r"C:\Users",
    r"D:\Users",
];

const HOME_UMBRELLA_SUBDIRS: &[&str] =
    &[".cache", ".local/share", "Library", "AppData"];

#[inline]
fn is_windows_drive_root(s: &str) -> bool {
    let b = s.strip_prefix(r"\\?\").unwrap_or(s).as_bytes();
    b.len() == 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && matches!(b[2], b'\\' | b'/')
}

#[inline]
fn is_windows_users_root(s: &str) -> bool {
    let u = s.strip_prefix(r"\\?\").unwrap_or(s).trim_end_matches(['/', '\\']);
    let b = u.as_bytes();
    b.len() == 8
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && matches!(b[2], b'\\' | b'/')
        && u.is_char_boundary(3)
        && u[3..].eq_ignore_ascii_case("users")
}

fn lexical_dir_key(p: &Path) -> String {
    let cleaned = lexical_clean(p);
    let raw = cleaned.to_string_lossy();
    let s = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let trimmed = if s.len() > 1 && !is_windows_drive_root(s) {
        s.trim_end_matches(['/', '\\'])
    } else {
        s
    };
    trimmed.to_owned()
}

fn push_home_lexical(out: &mut Vec<String>, home: &Path) {
    if home.as_os_str().is_empty() {
        return;
    }
    let home_key = lexical_dir_key(home);
    for &rel in HOME_UMBRELLA_SUBDIRS {
        out.push(lexical_dir_key(&home.join(rel)));
    }
    out.push(home_key);
}

fn push_home_canon(out: &mut Vec<String>, home: &Path) {
    if home.as_os_str().is_empty() {
        return;
    }
    let home_key = lexical_dir_key(home);
    if let Ok(canon) = fs::canonicalize(home) {
        let canon_key = lexical_dir_key(&canon);
        if canon_key != home_key {
            for &rel in HOME_UMBRELLA_SUBDIRS {
                out.push(lexical_dir_key(&canon.join(rel)));
            }
            out.push(canon_key);
        }
    }
}

fn finalize_sorted_keys(mut v: Vec<String>) -> Box<[String]> {
    v.sort_unstable();
    v.dedup();
    v.into_boxed_slice()
}

fn lexical_umbrella_list() -> &'static [String] {
    static LEX: OnceLock<Box<[String]>> = OnceLock::new();
    LEX.get_or_init(|| {
        let mut v: Vec<String> =
            Vec::with_capacity(STATIC_UMBRELLA_DIRS.len() + 38);
        v.extend(STATIC_UMBRELLA_DIRS.iter().map(|&d| d.to_owned()));
        for d in b'c'..=b'z' {
            v.push(format!("/mnt/{}", d as char));
        }
        if let Some(home) = crate::proc_shared::user_home_dir() {
            push_home_lexical(&mut v, &home);
        }
        if let Some(up) = crate::proc_shared::env_non_empty_path("USERPROFILE")
        {
            push_home_lexical(&mut v, &up);
        }
        if let Some(user) = std::env::var("USER")
            .ok()
            .filter(|u| !u.is_empty() && !u.contains('/'))
        {
            v.push(format!("/run/media/{user}"));
            v.push(format!("/media/{user}"));
        }
        if let Some(extra) = std::env::var_os("ZRG_EXTRA_UMBRELLA_DIRS") {
            for part in std::env::split_paths(&extra)
                .filter(|p| !p.as_os_str().is_empty())
            {
                v.push(lexical_dir_key(&part));
            }
        }
        finalize_sorted_keys(v)
    })
}

fn canon_umbrella_list() -> &'static [String] {
    static CANON: OnceLock<Box<[String]>> = OnceLock::new();
    CANON.get_or_init(|| {
        let mut v = Vec::new();
        if let Some(home) = crate::proc_shared::user_home_dir() {
            push_home_canon(&mut v, &home);
        }
        if let Some(up) = crate::proc_shared::env_non_empty_path("USERPROFILE")
        {
            push_home_canon(&mut v, &up);
        }
        if let Some(extra) = std::env::var_os("ZRG_EXTRA_UMBRELLA_DIRS") {
            for part in std::env::split_paths(&extra)
                .filter(|p| !p.as_os_str().is_empty())
            {
                if let Ok(canon) = fs::canonicalize(&part) {
                    v.push(lexical_dir_key(&canon));
                }
            }
        }
        finalize_sorted_keys(v)
    })
}

#[inline]
fn slice_contains_key(list: &[String], key: &str) -> bool {
    list.binary_search_by(|s| s.as_str().cmp(key)).is_ok()
        || (cfg!(windows) && list.iter().any(|u| u.eq_ignore_ascii_case(key)))
}

#[inline]
fn is_deep_project_under_home(key: &str) -> bool {
    static HOME_PREFIX: OnceLock<Option<String>> = OnceLock::new();
    if std::env::var_os("ZRG_EXTRA_UMBRELLA_DIRS").is_some() {
        return false;
    }
    let Some(home_key) = HOME_PREFIX
        .get_or_init(|| {
            crate::proc_shared::user_home_dir()
                .filter(|h| !h.as_os_str().is_empty())
                .map(|h| lexical_dir_key(&h))
        })
        .as_deref()
    else {
        return false;
    };
    let Some(rest) = key.strip_prefix(home_key) else { return false };
    let Some(sub) = rest.strip_prefix('/').or_else(|| rest.strip_prefix('\\'))
    else {
        return false;
    };
    !sub.is_empty()
        && !HOME_UMBRELLA_SUBDIRS.iter().any(|&u| {
            sub == u || (cfg!(windows) && sub.eq_ignore_ascii_case(u))
        })
}

#[inline]
fn is_wsl_drive_mount(key: &str) -> bool {
    key.strip_prefix("/mnt/").is_some_and(|r| {
        r.len() == 1
            && matches!(r.as_bytes()[0].to_ascii_lowercase(), b'c'..=b'z')
    })
}

#[inline]
fn is_umbrella_key(key: &str) -> bool {
    is_windows_drive_root(key)
        || is_windows_users_root(key)
        || is_wsl_drive_mount(key)
        || matches!(
            key,
            "/private" | "/System/Volumes/Data" | "/System/Volumes/Data/Users"
        )
        || ["/run/media/", "/media/"].iter().any(|pref| {
            key.strip_prefix(pref).is_some_and(|rest| {
                !rest.is_empty()
                    && !rest.starts_with('/')
                    && !rest.ends_with('/')
                    && rest.bytes().filter(|&b| b == b'/').count() <= 1
            })
        })
        || slice_contains_key(lexical_umbrella_list(), key)
        || (!is_deep_project_under_home(key)
            && slice_contains_key(canon_umbrella_list(), key))
}

#[inline]
fn canonicalize_dir(p: &Path) -> std::io::Result<PathBuf> {
    #[cfg(any(unix, windows))]
    {
        crate::trigram_index::canonicalize_clean(p)
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::canonicalize(p)
    }
}

#[inline]
fn canonical_is_umbrella(p: &Path) -> bool {
    canonicalize_dir(p)
        .ok()
        .is_some_and(|c| is_umbrella_key(&lexical_dir_key(&c)))
}

pub(crate) fn is_umbrella_dir(p: &Path) -> bool {
    is_umbrella_key(&lexical_dir_key(p)) || canonical_is_umbrella(p)
}

pub(crate) fn protected_umbrella_dirs() -> Vec<String> {
    let mut v: Vec<String> = lexical_umbrella_list()
        .iter()
        .chain(canon_umbrella_list().iter())
        .cloned()
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
pub(crate) fn check_bounded_discovery(
    paths: &[PathBuf],
    cwd: &Path,
    max_depth: Option<usize>,
) -> anyhow::Result<()> {
    check_bounded_discovery_cached(paths, cwd, false, max_depth).map(|_| ())
}

pub(crate) fn check_bounded_discovery_cached(
    paths: &[PathBuf],
    cwd: &Path,
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
    cwd_is_kernel_canonical: bool,
    max_depth: Option<usize>,
) -> anyhow::Result<Vec<(PathBuf, PathBuf)>> {
    if crate::telemetry::env_bool_flag("ZRG_ALLOW_UMBRELLA") == Some(true)
        || max_depth.is_some_and(|d| d <= 2)
    {
        return Ok(Vec::new());
    }
    let mut canon_dirs = Vec::new();
    for p in paths {
        if p == Path::new("-") {
            continue;
        }
        // Fast path for Unix implicit `.` (`getcwd()` is already an existing symlink-free dir).
        if cfg!(unix) && p == Path::new(".") {
            let resolved = lexical_clean(cwd);
            let key = lexical_dir_key(&resolved);
            if !is_umbrella_key(&key) {
                continue;
            }
            if fs::metadata(cwd).is_ok_and(|m| m.is_dir()) {
                bail_umbrella(&key, &resolved)?;
            }
            continue;
        }

        // Single normal relative component (`crates` or `crates/`): inspect the entry without a
        // trailing slash via `symlink_metadata` so regular files exit in 1 `lstat` and real
        // non-symlink child directories under canonical `cwd` skip `realpath` completely.
        #[cfg(unix)]
        {
            let mut comps = p.components();
            if let (Some(std::path::Component::Normal(child)), None) =
                (comps.next(), comps.next())
            {
                let direct = cwd.join(child);
                let Ok(sm) = fs::symlink_metadata(&direct) else { continue };
                let ft = sm.file_type();
                if ft.is_dir() {
                    let resolved = lexical_clean(&direct);
                    let key = lexical_dir_key(&resolved);
                    if is_umbrella_key(&key) {
                        bail_umbrella(&key, &resolved)?;
                    }
                    #[cfg(target_os = "linux")]
                    if cwd_is_kernel_canonical {
                        canon_dirs.push((direct.clone(), direct));
                    }
                    continue;
                }
                if !ft.is_symlink() {
                    continue;
                }
            }
        }

        let raw_target: std::borrow::Cow<'_, Path> = if p.is_absolute() {
            std::borrow::Cow::Borrowed(p)
        } else {
            std::borrow::Cow::Owned(cwd.join(p))
        };
        if !fs::metadata(&raw_target).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        let resolved = lexical_clean(&raw_target);
        let key = lexical_dir_key(&resolved);
        if is_umbrella_key(&key) {
            bail_umbrella(&key, &resolved)?;
        }
        if let Ok(canon) = canonicalize_dir(&raw_target) {
            if is_umbrella_key(&lexical_dir_key(&canon)) {
                bail_umbrella(&key, &resolved)?;
            }
            canon_dirs.push((raw_target.into_owned(), canon));
        }
    }
    Ok(canon_dirs)
}

#[cold]
fn bail_umbrella(key: &str, resolved: &Path) -> anyhow::Result<()> {
    let safe_base =
        crate::messages::sanitize_display_str(key.trim_end_matches('/'));
    let suggestion = if safe_base.is_empty() {
        "e.g. '/path/to/project'".to_owned()
    } else {
        format!("e.g. '{safe_base}/<project>'")
    };
    anyhow::bail!(
        "zrg safety guard: refusing unbounded recursive scan of umbrella directory '{}'.\n\
         Scope zrg to a specific project directory ({suggestion}), pass --max-depth 2, or set ZRG_ALLOW_UMBRELLA=1.\n\
         For whole-disk filename searches, use ZenFind (`zf` / `zfd`) instead.",
        crate::messages::sanitize_display_path(resolved),
    )
}

#[cfg(test)]
mod tests {
    use super::{is_umbrella_key, lexical_clean, lexical_dir_key};
    use std::path::{Path, PathBuf};

    #[cfg(target_os = "linux")]
    #[test]
    fn network_and_fuse_filesystems_are_not_watched() {
        for remote in [0x6969, 0xFF53_4D42, 0x6573_5546, 0x0102_1997] {
            assert!(super::is_remote_fs_magic(remote), "{remote:#x}");
        }
        // ext4, XFS, Btrfs, tmpfs and overlayfs.
        for local in
            [0xEF53, 0x5846_5342, 0x9123_683E, 0x0102_1994, 0x794C_7630]
        {
            assert!(!super::is_remote_fs_magic(local), "{local:#x}");
        }
        assert!(super::hides_remote_changes(-1), "unidentified filesystem");
    }

    #[test]
    fn umbrella_lexical_platform_and_symlink_escape_guards() {
        assert_eq!(lexical_clean(Path::new("../..")), PathBuf::from("../.."));
        assert_eq!(
            lexical_clean(Path::new("../../foo/bar/..")),
            PathBuf::from("../../foo")
        );
        assert_eq!(lexical_clean(Path::new("a/b/../..")), PathBuf::from("."));
        assert_eq!(
            lexical_clean(Path::new("/..")),
            PathBuf::from(std::path::MAIN_SEPARATOR_STR)
        );
        #[cfg(windows)]
        assert_eq!(lexical_clean(Path::new(r"C:\..")), PathBuf::from(r"C:\"));

        assert!(is_umbrella_key(&lexical_dir_key(Path::new(r"\\?\C:\Users"))));
        assert!(is_umbrella_key(&lexical_dir_key(Path::new(r"\\?\E:\"))));
        assert!(is_umbrella_key(&lexical_dir_key(Path::new(r"c:\users"))));
        assert!(is_umbrella_key("/System/Volumes/Data/Users"));
        assert!(is_umbrella_key("/private"));
        for sys_root in ["/proc", "/sys", "/dev", "/mnt/c", "/mnt/z", "/mnt/D"]
        {
            assert!(is_umbrella_key(sys_root), "{sys_root}");
        }
        assert!(!is_umbrella_key("/mnt/c/Users/alice/proj"));

        #[cfg(unix)]
        {
            let base = crate::proc_shared::safe_scratch_parent()
                .join(format!("zrg_sym_umbrella_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            std::fs::create_dir_all(&base).unwrap();
            std::os::unix::fs::symlink("/usr", base.join("escape")).unwrap();
            assert!(
                super::check_bounded_discovery(
                    &[PathBuf::from("escape/..")],
                    &base,
                    None
                )
                .is_err()
            );

            std::os::unix::fs::symlink("/", base.join("root_link")).unwrap();
            assert!(
                super::check_bounded_discovery(
                    &[PathBuf::from("root_link")],
                    &base,
                    None
                )
                .is_err()
            );

            std::fs::create_dir_all(base.join("sub")).unwrap();
            std::fs::write(base.join("a.rs"), b"fn main() {}\n").unwrap();
            let canon_base = std::fs::canonicalize(&base).unwrap();
            assert!(
                super::check_bounded_discovery(
                    &[PathBuf::from("sub"), PathBuf::from("a.rs")],
                    &canon_base,
                    None
                )
                .is_ok()
            );
            let _ = std::fs::remove_dir_all(&base);
        }
    }
}
