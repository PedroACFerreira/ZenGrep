use std::env;
use std::fs;
use std::hint::black_box;
#[cfg(unix)]
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[used]
static SHIM_BINARY_MARKER: &[u8; 32] = b"ZRG_GREP_SHIM_BINARY_MARKER_V01\0";

const EXE_SUFFIXES: &[&str] = if cfg!(windows) { &["", ".exe"] } else { &[""] };

/// Known system `grep` locations. The first two are tried before `PATH`: Debian 9/10 and Ubuntu
/// 18.04 (before `/usr` merge) and Alpine only have `/bin/grep`; macOS and BSD have
/// `/usr/bin/grep`. Windows has no fixed location, so only `ZRG_REAL_GREP` and `PATH` count there.
const SYSTEM_GREPS: &[&str] = if cfg!(windows) {
    &[]
} else {
    &[
        "/usr/bin/grep",
        "/bin/grep",
        "/opt/homebrew/bin/ggrep",
        "/usr/local/bin/ggrep",
        "/usr/local/bin/grep",
    ]
};

#[cfg(unix)]
pub(crate) type FileId = (u64, u64, u32);
#[cfg(not(unix))]
pub(crate) type FileId = PathBuf;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ZrgCaps {
    pub lacks_pcre2: bool,
    pub has_ascii_bsd: bool,
}

pub(crate) fn file_id(p: &Path) -> Option<FileId> {
    #[cfg(unix)]
    {
        fs::metadata(p).ok().filter(|m| m.is_file()).map(|m| (m.dev(), m.ino(), m.uid()))
    }
    #[cfg(not(unix))]
    {
        p.is_file().then(|| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()))
    }
}

#[inline]
#[cfg(unix)]
fn same_file_id(self_id: Option<&FileId>, dev: u64, ino: u64) -> bool {
    self_id.is_some_and(|&(sdev, sino, _)| sdev == dev && sino == ino)
}

fn is_distinct_regular_file(cand: &Path, self_id: Option<&FileId>) -> bool {
    #[cfg(unix)]
    {
        file_id(cand).is_some_and(|(dev, ino, _)| !same_file_id(self_id, dev, ino))
    }
    #[cfg(not(unix))]
    {
        file_id(cand).is_some_and(|id| self_id != Some(&id))
    }
}

fn scan_markers(
    cand: &Path,
    needles: &[&[u8]],
    max_bytes: usize,
    abort: u8,
    done_after_64k: u8,
    done_any_after_64k: u8,
) -> u8 {
    crate::proc_shared::scan_file_markers(
        cand,
        needles,
        max_bytes as u64,
        None,
        abort,
        done_after_64k,
        done_any_after_64k,
    )
}

const fn xor_bytes<const N: usize>(src: &[u8; N], key: u8) -> [u8; N] {
    let (mut out, mut i) = ([0u8; N], 0);
    while i < N {
        out[i] = src[i] ^ key;
        i += 1;
    }
    out
}

fn unmask<const N: usize>(masked: &[u8; N], key: u8) -> [u8; N] {
    let k = black_box(key);
    std::array::from_fn(|i| black_box(masked)[i] ^ k)
}

fn shim_needles() -> ([u8; 31], [u8; 29]) {
    const LEGACY: [u8; 29] = xor_bytes(b"zrg-grep-shim failed to exec ", 0x5a);
    let mut shim = [0u8; 31];
    shim.copy_from_slice(black_box(&SHIM_BINARY_MARKER[..31]));
    (shim, unmask(&LEGACY, 0x5a))
}

fn is_shim_file_name(p: &Path) -> bool {
    p.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.starts_with("zrg-grep-shim") || n.starts_with("grep-shim"))
}

fn has_shim_path(cand: &Path) -> bool {
    is_shim_file_name(cand)
        || (fs::symlink_metadata(cand).is_ok_and(|m| m.file_type().is_symlink())
            && fs::canonicalize(cand).is_ok_and(|c| is_shim_file_name(&c)))
}

fn is_shim_binary(cand: &Path) -> bool {
    if has_shim_path(cand) {
        return true;
    }
    let (shim, legacy) = shim_needles();
    scan_markers(cand, &[&shim, &legacy], 1 << 20, 0b11, 0, 0) != 0
}

fn is_root_owned_system_grep(cand: &Path, self_id: Option<&FileId>) -> bool {
    #[cfg(unix)]
    if matches!(cand.to_str(), Some("/usr/bin/grep" | "/bin/grep" | "/usr/bin/ggrep"))
        && let Ok(m) = fs::metadata(cand)
        && m.is_file()
        && m.uid() == 0
        && unsafe { libc::geteuid() } != 0
    {
        return !same_file_id(self_id, m.dev(), m.ino());
    }
    let _ = (cand, self_id);
    false
}

fn is_valid_real_grep(cand: &Path, self_id: Option<&FileId>) -> bool {
    is_root_owned_system_grep(cand, self_id)
        || (is_distinct_regular_file(cand, self_id) && !is_shim_binary(cand))
}

fn is_trusted_sibling_zrg(
    cand: &Path,
    cand_meta: Option<&fs::Metadata>,
    self_exe: &Path,
    self_id: Option<&FileId>,
) -> bool {
    #[cfg(unix)]
    if self_exe.parent() == cand.parent() && (cand_meta.is_some() || !has_shim_path(cand)) {
        let owned;
        let cm = match cand_meta {
            Some(m) => m,
            None => match fs::metadata(cand) {
                Ok(m) => {
                    owned = m;
                    &owned
                }
                Err(_) => return false,
            },
        };
        if cm.is_file()
            && cm.len() >= 1 << 20
            && !same_file_id(self_id, cm.dev(), cm.ino())
            && self_id
                .map(|&(_, _, uid)| uid)
                .or_else(|| fs::metadata(self_exe).ok().map(|em| em.uid()))
                == Some(cm.uid())
            && let Ok(mut f) = fs::File::open(cand)
        {
            let mut magic = [0u8; 4];
            return f.read_exact(&mut magic).is_ok()
                && crate::proc_shared::has_native_bin_magic(&magic);
        }
    }
    let _ = (cand, cand_meta, self_exe, self_id);
    false
}

#[cfg(unix)]
const SHIM_PROBE_MAGIC: &[u8; 8] = b"ZRGPRB03";
#[cfg(unix)]
const SHIM_PROBE_SLOTS: usize = 8;
#[cfg(unix)]
const SHIM_PROBE_SLOT_LEN: usize = 48;
#[cfg(unix)]
const SHIM_PROBE_FILE_LEN: usize = 8 + SHIM_PROBE_SLOTS * SHIM_PROBE_SLOT_LEN;
#[cfg(unix)]
const PROBE_PRESENT: u8 = 0b0_0001;
#[cfg(unix)]
const PROBE_VALID_ZRG: u8 = 0b0_0010;
#[cfg(unix)]
const PROBE_PCRE2_KNOWN: u8 = 0b0_0100;
#[cfg(unix)]
const PROBE_HAS_PCRE2: u8 = 0b0_1000;
#[cfg(unix)]
const PROBE_HAS_ASCII_BSD: u8 = 0b1_0000;
#[cfg(unix)]
const PROBE_ALL_FLAGS: u8 = 0b1_1111;

#[cfg(unix)]
fn shim_zrg_probe_cache_path() -> Option<PathBuf> {
    if let Some(dir) = crate::proc_shared::safe_non_tmp_env_dir("ZRG_CACHE_DIR") {
        return Some(dir.join(".shim_zrg_probe"));
    }
    let base = crate::proc_shared::safe_non_tmp_env_dir("XDG_CACHE_HOME").or_else(|| {
        crate::proc_shared::user_home_dir()
            .and_then(|h| crate::proc_shared::normalize_safe_non_tmp_abs_path(&h.join(".cache")))
    })?;
    Some(base.join("zrg/v2/.shim_zrg_probe"))
}

#[cfg(unix)]
#[derive(Default)]
struct ZrgProbeCache {
    table: Option<Option<[u8; SHIM_PROBE_FILE_LEN]>>,
}

#[cfg(not(unix))]
#[derive(Default)]
struct ZrgProbeCache;

#[cfg(unix)]
impl ZrgProbeCache {
    fn load_at(path: &Path) -> Option<[u8; SHIM_PROBE_FILE_LEN]> {
        let mut f = crate::proc_shared::open_owned_regular(path, Some(SHIM_PROBE_FILE_LEN as u64))?;
        let mut buf = [0u8; SHIM_PROBE_FILE_LEN];
        f.read_exact(&mut buf).ok()?;
        (&buf[..8] == SHIM_PROBE_MAGIC).then_some(buf)
    }

    fn lookup_in(buf: &[u8; SHIM_PROBE_FILE_LEN], md: &fs::Metadata) -> Option<u8> {
        let u64_at = |o: usize| u64::from_le_bytes(buf[o..o + 8].try_into().unwrap());
        let i64_at = |o: usize| i64::from_le_bytes(buf[o..o + 8].try_into().unwrap());
        for slot in 0..SHIM_PROBE_SLOTS {
            let b = 8 + slot * SHIM_PROBE_SLOT_LEN;
            let flags = buf[b + 40];
            if (flags & PROBE_PRESENT) == 0
                || (flags & !PROBE_ALL_FLAGS) != 0
                || buf[b + 41..b + 48] != [0u8; 7]
            {
                continue;
            }
            if u64_at(b) == md.dev()
                && u64_at(b + 8) == md.ino()
                && u64_at(b + 16) == md.len()
                && i64_at(b + 24) == md.mtime()
                && i64_at(b + 32) == md.mtime_nsec()
            {
                return Some(flags);
            }
        }
        None
    }

    fn lookup(&mut self, md: &fs::Metadata) -> Option<u8> {
        let tbl = self
            .table
            .get_or_insert_with(|| shim_zrg_probe_cache_path().and_then(|p| Self::load_at(&p)));
        Self::lookup_in(tbl.as_ref()?, md)
    }

    fn store_at(
        path: &Path,
        prev: Option<[u8; SHIM_PROBE_FILE_LEN]>,
        md: &fs::Metadata,
        flags: u8,
    ) -> Option<[u8; SHIM_PROBE_FILE_LEN]> {
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let parent = path.parent()?;
        if !parent.is_dir() {
            let _ = fs::DirBuilder::new().recursive(true).mode(0o700).create(parent);
        }
        let euid = unsafe { libc::geteuid() };
        if !fs::symlink_metadata(parent)
            .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink() && m.uid() == euid)
        {
            return None;
        }
        let mut buf = prev.or_else(|| Self::load_at(path)).unwrap_or_else(|| {
            let mut z = [0u8; SHIM_PROBE_FILE_LEN];
            z[..8].copy_from_slice(SHIM_PROBE_MAGIC);
            z
        });
        let u64_at = |s: &[u8], o: usize| u64::from_le_bytes(s[o..o + 8].try_into().unwrap());
        let mut replace_slot = SHIM_PROBE_SLOTS - 1;
        for slot in 0..SHIM_PROBE_SLOTS {
            let b = 8 + slot * SHIM_PROBE_SLOT_LEN;
            if (buf[b + 40] & PROBE_PRESENT) == 0
                || (u64_at(&buf, b) == md.dev() && u64_at(&buf, b + 8) == md.ino())
            {
                replace_slot = slot;
                break;
            }
        }
        if replace_slot > 0 {
            buf.copy_within(8..8 + replace_slot * SHIM_PROBE_SLOT_LEN, 8 + SHIM_PROBE_SLOT_LEN);
        }
        buf[8..16].copy_from_slice(&md.dev().to_le_bytes());
        buf[16..24].copy_from_slice(&md.ino().to_le_bytes());
        buf[24..32].copy_from_slice(&md.len().to_le_bytes());
        buf[32..40].copy_from_slice(&md.mtime().to_le_bytes());
        buf[40..48].copy_from_slice(&md.mtime_nsec().to_le_bytes());
        buf[48] = flags;
        buf[49..56].fill(0);
        let tmp = parent.join(format!(".shim_zrg_probe.tmp.{}", std::process::id()));
        let Ok(mut f) = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
        else {
            return None;
        };
        if f.write_all(&buf).is_ok() {
            drop(f);
            if fs::rename(&tmp, path).is_ok() {
                return Some(buf);
            }
        } else {
            drop(f);
        }
        let _ = fs::remove_file(&tmp);
        None
    }

    fn store(&mut self, md: &fs::Metadata, flags: u8) {
        let Some(path) = shim_zrg_probe_cache_path() else { return };
        let prev = self.table.and_then(|t| t);
        if let Some(updated) = Self::store_at(&path, prev, md, flags) {
            self.table = Some(Some(updated));
        }
    }
}

/// Validates `cand` as a genuine `zrg` binary and returns its `ZrgCaps`.
/// When `!check_pcre2`, checks `is_trusted_sibling_zrg` before opening `.shim_zrg_probe`.
fn probe_zrg_bin(
    cand: &Path,
    self_id: Option<&FileId>,
    sib_exe: Option<&Path>,
    check_pcre2: bool,
    cache: &mut ZrgProbeCache,
) -> Option<ZrgCaps> {
    const PCRE2_MSG: &[u8] = b"PCRE2 is not available in this build of ripgrep";
    // XOR-mask at compile time so `zrg-grep-shim` never embeds `zrg` markers in `.rodata`.
    const CORE: [u8; 31] = xor_bytes(b"ZRG_CORE_RELEASE_BINARY_MKR_V01", 0x5a);
    const ASCII_BSD: [u8; 23] = xor_bytes(b"ZRG_PCRE2_ASCII_BSD_V01", 0x5a);

    if is_shim_file_name(cand) {
        return None;
    }
    #[cfg(unix)]
    let md = {
        let sm = fs::symlink_metadata(cand).ok()?;
        let m = if sm.file_type().is_symlink() {
            if fs::canonicalize(cand).is_ok_and(|c| is_shim_file_name(&c)) {
                return None;
            }
            fs::metadata(cand).ok().filter(|m| m.is_file())?
        } else {
            if !sm.is_file() {
                return None;
            }
            sm
        };
        if same_file_id(self_id, m.dev(), m.ino()) {
            return None;
        }
        if !check_pcre2
            && sib_exe.is_some_and(|exe| is_trusted_sibling_zrg(cand, Some(&m), exe, self_id))
        {
            return Some(ZrgCaps::default());
        }
        if let Some(flags) = cache.lookup(&m) {
            if (flags & PROBE_VALID_ZRG) == 0 {
                return None;
            }
            if !check_pcre2 {
                return Some(ZrgCaps::default());
            }
            if (flags & PROBE_PCRE2_KNOWN) != 0 {
                return Some(ZrgCaps {
                    lacks_pcre2: (flags & PROBE_HAS_PCRE2) == 0,
                    has_ascii_bsd: (flags & PROBE_HAS_ASCII_BSD) != 0,
                });
            }
        }
        m
    };
    #[cfg(not(unix))]
    {
        let _ = cache;
        if has_shim_path(cand) || !is_distinct_regular_file(cand, self_id) {
            return None;
        }
    }

    #[cfg(unix)]
    let trusted_sib =
        sib_exe.is_some_and(|exe| is_trusted_sibling_zrg(cand, Some(&md), exe, self_id));
    #[cfg(not(unix))]
    let trusted_sib = sib_exe.is_some_and(|exe| is_trusted_sibling_zrg(cand, None, exe, self_id));

    let ascii_bsd = unmask(&ASCII_BSD, 0x5a);
    if trusted_sib {
        if !check_pcre2 {
            return Some(ZrgCaps::default());
        }
        // `PCRE2_MSG` (`0b01`) and `ascii_bsd` (`0b10`) are mutually exclusive across PCRE2 vs
        // non-PCRE2 builds, so finding either immediately settles both capability bits.
        let hits = scan_markers(cand, &[PCRE2_MSG, &ascii_bsd], 64 << 20, 0b11, 0, 0);
        let lacks_pcre2 = (hits & 0b01) != 0;
        let has_ascii_bsd = (hits & 0b10) != 0;
        #[cfg(unix)]
        cache.store(
            &md,
            PROBE_PRESENT
                | PROBE_VALID_ZRG
                | PROBE_PCRE2_KNOWN
                | if lacks_pcre2 { 0 } else { PROBE_HAS_PCRE2 }
                | if has_ascii_bsd { PROBE_HAS_ASCII_BSD } else { 0 },
        );
        return Some(ZrgCaps { lacks_pcre2, has_ascii_bsd });
    }

    let ((shim, legacy), core) = (shim_needles(), unmask(&CORE, 0x5a));
    #[cfg(unix)]
    let hits = scan_markers(
        cand,
        &[&shim, &legacy, &core, PCRE2_MSG, &ascii_bsd],
        64 << 20,
        0b00011,
        0b00100,
        0b11000,
    );
    #[cfg(not(unix))]
    let hits = if check_pcre2 {
        scan_markers(
            cand,
            &[&shim, &legacy, &core, PCRE2_MSG, &ascii_bsd],
            64 << 20,
            0b00011,
            0b00100,
            0b11000,
        )
    } else {
        scan_markers(cand, &[&shim, &legacy, &core], 64 << 20, 0b00011, 0b00100, 0)
    };
    let valid = (hits & 0b00011) == 0 && (hits & 0b00100) != 0;
    let lacks_pcre2 = (hits & 0b01000) != 0;
    let has_ascii_bsd = (hits & 0b10000) != 0;
    #[cfg(unix)]
    cache.store(
        &md,
        PROBE_PRESENT
            | if valid {
                PROBE_VALID_ZRG
                    | PROBE_PCRE2_KNOWN
                    | if lacks_pcre2 { 0 } else { PROBE_HAS_PCRE2 }
                    | if has_ascii_bsd { PROBE_HAS_ASCII_BSD } else { 0 }
            } else {
                0
            },
    );
    valid.then_some(ZrgCaps {
        lacks_pcre2: check_pcre2 && lacks_pcre2,
        has_ascii_bsd: check_pcre2 && has_ascii_bsd,
    })
}

fn find_in_dirs<T>(
    dirs: impl IntoIterator<Item = PathBuf>,
    names: &[&str],
    mut f: impl FnMut(&Path) -> Option<T>,
) -> Option<T> {
    for dir in dirs.into_iter().filter(|d| d.is_absolute()) {
        for name in names {
            for sfx in EXE_SUFFIXES {
                if let Some(v) = f(&dir.join(format!("{name}{sfx}"))) {
                    return Some(v);
                }
            }
        }
    }
    None
}

pub(crate) fn resolve_zrg_bin(
    self_exe: Option<&Path>,
    self_id: Option<&FileId>,
    check_pcre2: bool,
) -> Option<(PathBuf, ZrgCaps)> {
    let mut cache = ZrgProbeCache::default();
    let mut probe = |c: &Path, sib: Option<&Path>| {
        probe_zrg_bin(c, self_id, sib, check_pcre2, &mut cache).map(|caps| (c.to_path_buf(), caps))
    };
    if let Some(hit) = env::var_os("ZRG_BIN")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .and_then(|p| probe(&p, None))
    {
        return Some(hit);
    }
    if let Some(exe) = self_exe {
        if let Some(hit) =
            find_in_dirs(exe.parent().map(Path::to_path_buf), &["zrg"], |c| probe(c, Some(exe)))
        {
            return Some(hit);
        }
        if let Ok(canon) = fs::canonicalize(exe)
            && canon != exe
            && let Some(hit) = find_in_dirs(canon.parent().map(Path::to_path_buf), &["zrg"], |c| {
                probe(c, Some(&canon))
            })
        {
            return Some(hit);
        }
    }
    find_in_dirs(env::split_paths(&env::var_os("PATH")?), &["zrg"], |c| probe(c, None))
}

pub(crate) fn current_shim_depth() -> u32 {
    env::var("ZRG_SHIM_DEPTH").ok().and_then(|v| v.parse().ok()).unwrap_or(0)
}

pub(crate) fn resolve_real_grep(prog: &str, self_id: Option<&FileId>) -> Option<PathBuf> {
    let ok = |p: &Path| is_valid_real_grep(p, self_id);
    let depth = current_shim_depth();
    if depth == 0 {
        if let Some(pb) =
            env::var_os("ZRG_REAL_GREP").map(PathBuf::from).filter(|p| p.is_absolute() && ok(p))
        {
            return Some(pb);
        }
        // On macOS and BSDs `/usr/bin/grep` is BSD grep (lacking `-P`, `-z`, etc.), so prefer GNU
        // `ggrep` or a non-shim `grep` on `PATH` before falling back to `/usr/bin/grep`.
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
        ))]
        for cand in [
            "/opt/homebrew/bin/ggrep",
            "/usr/local/bin/ggrep",
            "/opt/local/bin/ggrep",
            "/usr/pkg/bin/ggrep",
        ] {
            let p = Path::new(cand);
            if ok(p) {
                return Some(p.to_path_buf());
            }
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
        )))]
        if let Some(sys) = SYSTEM_GREPS.iter().take(2).map(Path::new).find(|p| ok(p)) {
            return Some(sys.to_path_buf());
        }
        let names: &[&str] = if prog == "grep" { &["grep"] } else { &["grep", prog] };
        if let Some(found) = env::var_os("PATH").and_then(|pv| {
            find_in_dirs(env::split_paths(&pv), names, |c| ok(c).then(|| c.to_path_buf()))
        }) {
            return Some(found);
        }
    }
    (depth <= 2).then(|| SYSTEM_GREPS.iter().map(PathBuf::from).find(|p| ok(p)))?
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn probe_cache_v03_and_trusted_sibling_fast_path() {
        let scratch = crate::proc_shared::safe_scratch_parent();
        let tdir = scratch.join(format!("zrg_prb_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tdir);
        fs::create_dir_all(&tdir).unwrap();
        let cpath = tdir.join(".shim_zrg_probe");
        let mut mds = Vec::new();
        let mut prev = None;
        for s in 0..10u8 {
            let fp = tdir.join(format!("b{s}"));
            fs::write(&fp, [s]).unwrap();
            let md = fs::metadata(&fp).unwrap();
            let fl = PROBE_PRESENT
                | PROBE_VALID_ZRG
                | PROBE_PCRE2_KNOWN
                | ((s & 1) * (PROBE_HAS_PCRE2 | PROBE_HAS_ASCII_BSD));
            prev = ZrgProbeCache::store_at(&cpath, prev, &md, fl);
            mds.push(md);
        }
        let disk = ZrgProbeCache::load_at(&cpath).expect("ZRGPRB03 file");
        assert_eq!(&disk[..8], b"ZRGPRB03");
        assert_eq!(ZrgProbeCache::lookup_in(&disk, &mds[0]), None);
        assert_eq!(ZrgProbeCache::lookup_in(&disk, &mds[1]), None);
        assert_eq!(
            ZrgProbeCache::lookup_in(&disk, &mds[2]),
            Some(PROBE_PRESENT | PROBE_VALID_ZRG | PROBE_PCRE2_KNOWN)
        );
        assert_eq!(
            ZrgProbeCache::lookup_in(&disk, &mds[9]),
            Some(
                PROBE_PRESENT
                    | PROBE_VALID_ZRG
                    | PROBE_PCRE2_KNOWN
                    | PROBE_HAS_PCRE2
                    | PROBE_HAS_ASCII_BSD
            )
        );

        let sib_dir = tdir.join("sib");
        fs::create_dir_all(&sib_dir).unwrap();
        let fake_shim = sib_dir.join("grep");
        fs::write(&fake_shim, b"\x7fELFshim").unwrap();
        let fake_zrg = sib_dir.join("zrg");
        let mut bin_img = vec![0u8; (1 << 20) + 128];
        bin_img[..4].copy_from_slice(b"\x7fELF");
        let mkr = unmask(&xor_bytes(b"ZRG_PCRE2_ASCII_BSD_V01", 0x5a), 0x5a);
        bin_img[64..64 + mkr.len()].copy_from_slice(&mkr);
        fs::write(&fake_zrg, &bin_img).unwrap();
        let sid = file_id(&fake_shim);

        let mut cache = ZrgProbeCache::default();
        assert_eq!(
            probe_zrg_bin(&fake_zrg, sid.as_ref(), Some(&fake_shim), false, &mut cache),
            Some(ZrgCaps::default())
        );
        assert!(cache.table.is_none());
        assert_eq!(
            probe_zrg_bin(&fake_zrg, sid.as_ref(), Some(&fake_shim), true, &mut cache),
            Some(ZrgCaps { lacks_pcre2: false, has_ascii_bsd: true })
        );
        let _ = fs::remove_dir_all(&tdir);
    }
}
