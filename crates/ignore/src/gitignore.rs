/*!
The gitignore module provides a way to match globs from a gitignore file
against file paths.

Note that this module implements the specification as described in the
`gitignore` man page from scratch. That is, this module does *not* shell out to
the `git` command line tool.
*/

use std::{
    collections::HashMap,
    ffi::OsStr,
    fs::File,
    io::{self, BufRead, BufReader, ErrorKind, Read},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use globset::{Candidate, GlobBuilder, GlobSet, GlobSetBuilder};

use crate::{
    Error, Match, PartialErrorBuilder,
    pathutil::{is_file_name, strip_prefix},
};

/// Maximum bytes read from a single ignore file (`256 MiB`), preventing
/// unbounded allocations on pathological inputs while honoring large
/// auto-generated `.gitignore` files in parity with `git` and `ripgrep`.
#[doc(hidden)]
pub const MAX_IGNORE_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Glob represents a single glob in a gitignore file.
///
/// This is used to report information about the highest precedent glob that
/// matched in one or more gitignore files.
#[derive(Clone, Debug)]
pub struct Glob {
    from: Option<PathBuf>,
    original: String,
    actual: String,
    is_whitelist: bool,
    is_only_dir: bool,
}

impl Glob {
    /// Returns the file path that defined this glob.
    pub fn from(&self) -> Option<&Path> {
        self.from.as_deref()
    }

    /// The original glob as it was defined in a gitignore file.
    pub fn original(&self) -> &str {
        &self.original
    }

    /// The actual glob that was compiled to respect gitignore semantics.
    pub fn actual(&self) -> &str {
        &self.actual
    }

    /// Whether this was a whitelisted glob or not.
    pub fn is_whitelist(&self) -> bool {
        self.is_whitelist
    }

    /// Whether this glob must match a directory or not.
    pub fn is_only_dir(&self) -> bool {
        self.is_only_dir
    }

    fn has_doublestar_prefix(&self) -> bool {
        self.actual.starts_with("**/") || self.actual == "**"
    }
}

/// Gitignore is a matcher for the globs in one or more gitignore files
/// in the same directory.
#[derive(Clone, Debug)]
pub struct Gitignore {
    set: GlobSet,
    root: PathBuf,
    globs: Vec<Glob>,
    num_ignores: u64,
    num_whitelists: u64,
}

impl Gitignore {
    /// Creates a new gitignore matcher from the gitignore file path given.
    ///
    /// Note that I/O errors are ignored. For more granular control over
    /// errors, use `GitignoreBuilder`.
    pub fn new<P: AsRef<Path>>(
        gitignore_path: P,
    ) -> (Gitignore, Option<Error>) {
        let path = gitignore_path.as_ref();
        let parent = path.parent().unwrap_or(Path::new("/"));
        let mut builder = GitignoreBuilder::new(parent);
        let mut errs = PartialErrorBuilder::default();
        errs.maybe_push_ignore_io(builder.add(path));
        match builder.build() {
            Ok(gi) => (gi, errs.into_error_option()),
            Err(err) => {
                errs.push(err);
                (Gitignore::empty(), errs.into_error_option())
            }
        }
    }

    /// Creates a new empty gitignore matcher that never matches anything.
    pub fn empty() -> Gitignore {
        Gitignore::empty_with_root(PathBuf::from(""))
    }

    fn empty_with_root(root: PathBuf) -> Gitignore {
        Gitignore {
            set: GlobSet::empty(),
            root,
            globs: vec![],
            num_ignores: 0,
            num_whitelists: 0,
        }
    }

    /// Returns the directory containing this gitignore matcher.
    pub fn path(&self) -> &Path {
        &self.root
    }

    /// Returns true if and only if this gitignore has zero globs.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    /// Returns the total number of globs.
    #[inline]
    pub fn len(&self) -> usize {
        self.set.len()
    }

    /// Returns the total number of ignore globs.
    #[inline]
    pub fn num_ignores(&self) -> u64 {
        self.num_ignores
    }

    /// Returns the total number of whitelisted globs.
    #[inline]
    pub fn num_whitelists(&self) -> u64 {
        self.num_whitelists
    }

    /// Returns whether the given path (file or directory) matched a pattern in
    /// this gitignore matcher.
    #[inline]
    pub fn matched<P: AsRef<Path>>(
        &self,
        path: P,
        is_dir: bool,
    ) -> Match<&Glob> {
        if self.is_empty() {
            return Match::None;
        }
        let path = path.as_ref();
        let stripped = self.strip(path);
        let candidate =
            if stripped.as_os_str().is_empty() { path } else { stripped };
        self.matched_stripped(candidate, is_dir)
    }

    /// Returns whether the given path (file or directory, and expected to be
    /// under the root) or any of its parent directories (up to the root)
    /// matched a pattern in this gitignore matcher.
    ///
    /// # Panics
    ///
    /// This method panics if the given file path is not under the root path
    /// of this matcher.
    pub fn matched_path_or_any_parents<P: AsRef<Path>>(
        &self,
        path: P,
        is_dir: bool,
    ) -> Match<&Glob> {
        if self.is_empty() {
            return Match::None;
        }
        let mut path = self.strip(path.as_ref());
        assert!(!path.has_root(), "path is expected to be under the root");

        match self.matched_stripped(path, is_dir) {
            Match::None => (),
            a_match => return a_match,
        }
        while let Some(parent) = path.parent() {
            match self.matched_stripped(parent, true) {
                Match::None => path = parent,
                a_match => return a_match,
            }
        }
        Match::None
    }

    fn matched_stripped<P: AsRef<Path>>(
        &self,
        path: P,
        is_dir: bool,
    ) -> Match<&Glob> {
        if self.is_empty() {
            return Match::None;
        }
        if self.globs.len() == 1 {
            let glob = &self.globs[0];
            if (!glob.is_only_dir() || is_dir) && self.set.is_match(path) {
                return if glob.is_whitelist() {
                    Match::Whitelist(glob)
                } else {
                    Match::Ignore(glob)
                };
            }
            return Match::None;
        }
        crate::with_matches_scratch(|matches| {
            let candidate = Candidate::new(path.as_ref());
            self.set.matches_candidate_into(&candidate, matches);
            for &i in matches.iter().rev() {
                let glob = &self.globs[i];
                if !glob.is_only_dir() || is_dir {
                    return if glob.is_whitelist() {
                        Match::Whitelist(glob)
                    } else {
                        Match::Ignore(glob)
                    };
                }
            }
            Match::None
        })
    }

    fn strip<'a, P: 'a + AsRef<Path> + ?Sized>(
        &'a self,
        path: &'a P,
    ) -> &'a Path {
        let mut path = path.as_ref();
        if let Some(p) = strip_prefix("./", path) {
            path = p;
        }
        if self.root != Path::new(".") && !is_file_name(path) {
            if let Some(p) = strip_prefix(&self.root, path) {
                path = strip_prefix("/", p).unwrap_or(p);
            }
        }
        path
    }
}

fn trim_trailing_unescaped_spaces(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut last_space = None;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                if i + 1 >= bytes.len() {
                    return line;
                }
                i += 2;
                last_space = None;
            }
            b' ' => {
                if last_space.is_none() {
                    last_space = Some(i);
                }
                i += 1;
            }
            _ => {
                last_space = None;
                i += 1;
            }
        }
    }
    &line[..last_space.unwrap_or(line.len())]
}

/// Builds a matcher for a single set of globs from a .gitignore file.
#[derive(Clone, Debug)]
pub struct GitignoreBuilder {
    builder: GlobSetBuilder,
    root: PathBuf,
    globs: Vec<Glob>,
    case_insensitive: bool,
    allow_unclosed_class: bool,
}

impl GitignoreBuilder {
    /// Create a new builder for a gitignore file rooted at `root`.
    pub fn new<P: AsRef<Path>>(root: P) -> GitignoreBuilder {
        let root = root.as_ref();
        GitignoreBuilder {
            builder: GlobSetBuilder::new(),
            root: strip_prefix("./", root).unwrap_or(root).to_path_buf(),
            globs: vec![],
            case_insensitive: false,
            allow_unclosed_class: true,
        }
    }

    /// Builds a new matcher from the globs added so far.
    pub fn build(&self) -> Result<Gitignore, Error> {
        if self.globs.is_empty() {
            return Ok(Gitignore::empty_with_root(self.root.clone()));
        }
        let nignore = self.globs.iter().filter(|g| !g.is_whitelist()).count();
        let nwhite = self.globs.len() - nignore;
        let set = self
            .builder
            .build()
            .map_err(|err| Error::Glob { glob: None, err: err.to_string() })?;
        Ok(Gitignore {
            set,
            root: self.root.clone(),
            globs: self.globs.clone(),
            num_ignores: nignore as u64,
            num_whitelists: nwhite as u64,
        })
    }

    /// Build a global gitignore matcher using the configuration in this builder.
    pub fn build_global(self) -> (Gitignore, Option<Error>) {
        let (gi, _, err) = self.build_global_with_include_if(None, None);
        (gi, err)
    }

    /// Like `build_global_with_include_if`, also returning every file whose
    /// contents (or absence) determined the matcher.
    pub(crate) fn build_global_tracked(
        self,
        git_dir: Option<&Path>,
        worktree_dir: Option<&Path>,
    ) -> (Gitignore, Vec<PathBuf>, Option<Error>) {
        GLOBAL_INPUTS.set(Some(Vec::new()));
        let (gi, _, err) =
            self.build_global_with_include_if(git_dir, worktree_dir);
        (gi, GLOBAL_INPUTS.take().unwrap_or_default(), err)
    }

    pub(crate) fn build_global_with_include_if(
        mut self,
        git_dir: Option<&Path>,
        worktree_dir: Option<&Path>,
    ) -> (Gitignore, bool, Option<Error>) {
        let (opt_path, _, has_include_if) =
            gitconfig_excludes_and_includes_inner(git_dir, worktree_dir);
        let Some(path) = opt_path else {
            return (Gitignore::empty(), has_include_if, None);
        };
        track_global_input(&path);
        if !path.is_file() {
            return (Gitignore::empty(), has_include_if, None);
        }
        let mut errs = PartialErrorBuilder::default();
        errs.maybe_push_ignore_io(self.add(path));
        match self.build() {
            Ok(gi) => (gi, has_include_if, errs.into_error_option()),
            Err(err) => {
                errs.push(err);
                (Gitignore::empty(), has_include_if, errs.into_error_option())
            }
        }
    }

    /// Add each glob from the file path given.
    pub fn add<P: AsRef<Path>>(&mut self, path: P) -> Option<Error> {
        let path = path.as_ref();
        let observe_active = is_ignore_observer_active();
        let is_symlink_source = std::fs::symlink_metadata(path)
            .is_ok_and(|m| m.file_type().is_symlink());
        let file = match open_safe_ignore_file(path) {
            Ok(file) => file,
            Err(err) => {
                if observe_active {
                    record_observed_ignore_file(path, None);
                }
                return Some(Error::Io(err).with_path(path));
            }
        };
        log::debug!("opened gitignore file: {}", path.display());

        let mut cursor_rdr;
        let mut file_rdr;
        let rdr: &mut dyn BufRead = if observe_active {
            let mut raw = Vec::new();
            if let Err(err) = io::Read::take(file, MAX_IGNORE_FILE_BYTES)
                .read_to_end(&mut raw)
            {
                return Some(Error::Io(err).with_path(path));
            }
            record_observed_ignore_file(path, Some(fnv64_bytes(&raw)));
            cursor_rdr = io::Cursor::new(raw);
            &mut cursor_rdr
        } else {
            file_rdr =
                BufReader::new(io::Read::take(file, MAX_IGNORE_FILE_BYTES));
            &mut file_rdr
        };

        let mut errs = PartialErrorBuilder::default();
        for (i, line) in rdr.lines().enumerate() {
            let lineno = (i + 1) as u64;
            let line = match line {
                Ok(line) => line,
                Err(err) => {
                    let is_invalid = err.kind() == ErrorKind::InvalidData;
                    errs.push(Error::Io(err).tagged(path, lineno));
                    if is_invalid {
                        continue;
                    }
                    break;
                }
            };
            let line = if i == 0 {
                line.trim_start_matches('\u{feff}')
            } else {
                &line
            };
            if let Err(err) = self.add_line(Some(path.to_path_buf()), line) {
                let err = match err {
                    Error::Glob { .. } if is_symlink_source => Error::Glob {
                        glob: None,
                        err: "invalid glob syntax in symlinked ignore file"
                            .to_string(),
                    },
                    other => other,
                };
                errs.push(err.tagged(path, lineno));
            }
        }
        errs.into_error_option()
    }

    #[cfg(test)]
    fn add_str(
        &mut self,
        from: Option<PathBuf>,
        gitignore: &str,
    ) -> Result<&mut GitignoreBuilder, Error> {
        for line in gitignore.lines() {
            self.add_line(from.clone(), line)?;
        }
        Ok(self)
    }

    /// Add a line from a gitignore file to this builder.
    pub fn add_line(
        &mut self,
        from: Option<PathBuf>,
        mut line: &str,
    ) -> Result<&mut GitignoreBuilder, Error> {
        if line.starts_with('#') {
            return Ok(self);
        }
        line = trim_trailing_unescaped_spaces(line);
        if line.is_empty() {
            return Ok(self);
        }
        let mut glob = Glob {
            from,
            original: line.to_string(),
            actual: String::new(),
            is_whitelist: false,
            is_only_dir: false,
        };
        let mut is_absolute = false;
        if line.starts_with("\\!") || line.starts_with("\\#") {
            line = &line[1..];
            is_absolute = line.starts_with('/');
        } else {
            if line.starts_with('!') {
                glob.is_whitelist = true;
                line = &line[1..];
            }
            if line.starts_with('/') {
                line = &line[1..];
                is_absolute = true;
            }
        }
        if line.is_empty() {
            return Ok(self);
        }
        if line.ends_with('/') {
            glob.is_only_dir = true;
            line = &line[..line.len() - 1];
            // An odd run of backslashes escapes the slash itself, so its last
            // one goes too. An even run is only escaped backslashes.
            let slashes = line.bytes().rev().take_while(|&b| b == b'\\');
            if slashes.count() % 2 == 1 {
                line = &line[..line.len() - 1];
            }
        }
        glob.actual = line.to_string();
        if !is_absolute && !line.contains('/') && !glob.has_doublestar_prefix()
        {
            glob.actual = format!("**/{}", glob.actual);
        }
        if glob.actual.ends_with("/**") {
            glob.actual.push_str("/*");
        }
        let parsed = GlobBuilder::new(&glob.actual)
            .literal_separator(true)
            .case_insensitive(self.case_insensitive)
            .backslash_escape(true)
            .allow_unclosed_class(self.allow_unclosed_class)
            .build()
            .map_err(|err| Error::Glob {
                glob: Some(glob.original.clone()),
                err: err.kind().to_string(),
            })?;
        self.builder.add(parsed);
        self.globs.push(glob);
        Ok(self)
    }

    /// Toggle whether the globs should be matched case insensitively or not.
    pub fn case_insensitive(
        &mut self,
        yes: bool,
    ) -> Result<&mut GitignoreBuilder, Error> {
        self.case_insensitive = yes;
        Ok(self)
    }

    /// Toggle whether unclosed character classes are allowed.
    pub fn allow_unclosed_class(
        &mut self,
        yes: bool,
    ) -> &mut GitignoreBuilder {
        self.allow_unclosed_class = yes;
        self
    }
}

type ObserverMap = Mutex<HashMap<PathBuf, Option<u64>>>;
static ACTIVE_OBSERVERS: AtomicUsize = AtomicUsize::new(0);
static OBSERVERS: Mutex<Vec<Arc<ObserverMap>>> = Mutex::new(Vec::new());

#[doc(hidden)]
pub fn fnv64_bytes(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325u64, |h, &b| {
        (h ^ (b as u64)).wrapping_mul(0x100000001b3)
    })
}

#[inline]
pub(crate) fn is_ignore_observer_active() -> bool {
    ACTIVE_OBSERVERS.load(Ordering::Relaxed) > 0
}

pub(crate) fn record_observed_ignore_file(path: &Path, hash: Option<u64>) {
    let key = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_or_else(|_| path.to_path_buf(), |c| c.join(path))
    };
    if let Ok(list) = OBSERVERS.lock() {
        for m in list.iter() {
            if let Ok(mut guard) = m.lock() {
                guard.insert(key.clone(), hash);
            }
        }
    }
}

/// RAII guard used by `zrg` index builds to record exact content hashes of
/// ignore files as they are evaluated during `WalkParallel`.
#[doc(hidden)]
pub struct WalkIgnoreObserverGuard(Arc<ObserverMap>);

impl WalkIgnoreObserverGuard {
    /// Start observing ignore-file evaluations on all threads until dropped.
    pub fn start() -> Self {
        let map = Arc::new(Mutex::new(HashMap::new()));
        if let Ok(mut list) = OBSERVERS.lock() {
            list.push(Arc::clone(&map));
            ACTIVE_OBSERVERS.fetch_add(1, Ordering::SeqCst);
        }
        Self(map)
    }

    /// Drain the observed `(abs_path -> Option<fnv64_content_hash>)` map.
    pub fn snapshot(&self) -> HashMap<PathBuf, Option<u64>> {
        self.0.lock().map(|m| m.clone()).unwrap_or_default()
    }
}

impl Drop for WalkIgnoreObserverGuard {
    fn drop(&mut self) {
        if let Ok(mut list) = OBSERVERS.lock()
            && let Some(pos) =
                list.iter().position(|x| Arc::ptr_eq(x, &self.0))
        {
            list.swap_remove(pos);
            ACTIVE_OBSERVERS.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

#[cfg(unix)]
fn euid_egid() -> (u32, u32) {
    static IDS: std::sync::OnceLock<(u32, u32)> = std::sync::OnceLock::new();
    *IDS.get_or_init(|| unsafe { (libc::geteuid(), libc::getegid()) })
}

/// Whether the effective group is a user-private group whose only member is
/// the effective user. Resolving this costs NSS lookups (`getpwuid_r` and
/// `getgrgid_r`), so it is only evaluated for group-writable files.
#[cfg(unix)]
fn egid_is_sole_private_group() -> bool {
    static SOLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SOLE.get_or_init(|| unsafe {
        let (euid, egid) = euid_egid();
        let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut pbuf = [0u8; 2048];
        let mut pw_res: *mut libc::passwd = std::ptr::null_mut();
        if libc::getpwuid_r(
            euid,
            pwd.as_mut_ptr(),
            pbuf.as_mut_ptr().cast(),
            pbuf.len(),
            &mut pw_res,
        ) != 0
            || pw_res.is_null()
        {
            return false;
        }
        let pw = pwd.assume_init_ref();
        if pw.pw_gid != egid || pw.pw_name.is_null() {
            return false;
        }
        let self_name = std::ffi::CStr::from_ptr(pw.pw_name).to_bytes();

        let mut grp = std::mem::MaybeUninit::<libc::group>::uninit();
        let mut gbuf = [0u8; 4096];
        let mut gr_res: *mut libc::group = std::ptr::null_mut();
        if libc::getgrgid_r(
            egid,
            grp.as_mut_ptr(),
            gbuf.as_mut_ptr().cast(),
            gbuf.len(),
            &mut gr_res,
        ) != 0
            || gr_res.is_null()
        {
            return false;
        }
        let gr = grp.assume_init_ref();
        if gr.gr_name.is_null()
            || std::ffi::CStr::from_ptr(gr.gr_name).to_bytes() != self_name
        {
            return false;
        }
        let mut mem_ptr = gr.gr_mem;
        while !mem_ptr.is_null() && !(*mem_ptr).is_null() {
            if std::ffi::CStr::from_ptr(*mem_ptr).to_bytes() != self_name {
                return false;
            }
            mem_ptr = mem_ptr.add(1);
        }
        true
    })
}

#[cfg(unix)]
fn file_mode_untrusted_writable(
    md: &std::fs::Metadata,
    euid: u32,
    parent_setgid: bool,
) -> bool {
    use std::os::unix::fs::MetadataExt;
    let mode = md.mode();
    (mode & 0o0002) != 0
        || ((mode & 0o0020) != 0
            && (md.uid() != euid
                || parent_setgid
                || md.gid() != euid_egid().1
                || !egid_is_sole_private_group()))
}

/// Returns `true` if `path` names a Win32 device/pipe namespace or a reserved
/// DOS device basename (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`,
/// `COM1`..`COM9`, `LPT1`..`LPT9`, with or without extension/ADS stream).
#[doc(hidden)]
pub fn is_windows_device_or_pipe_path(path: &Path) -> bool {
    let b = path.as_os_str().as_encoded_bytes();
    let has_pfx = |pfx: &[u8]| {
        b.len() >= pfx.len()
            && b[..pfx.len()].iter().zip(pfx).all(|(&x, &p)| {
                if p == b'/' {
                    x == b'/' || x == b'\\'
                } else {
                    x.eq_ignore_ascii_case(&p)
                }
            })
    };
    if [b"//./".as_slice(), b"//?/pipe/", b"//?/globalroot/", b"//?/unc/./"]
        .into_iter()
        .any(has_pfx)
    {
        return true;
    }
    b.split(|&c| c == b'\\' || c == b'/').any(|seg| {
        let stem = seg.split(|&c| c == b'.' || c == b':').next().unwrap_or(&[]);
        let Some(end) = stem.iter().rposition(|&c| c != b' ' && c != b'.') else {
            return false;
        };
        let s = &stem[..=end];
        matches!(s.len(), 3 if [b"CON", b"PRN", b"AUX", b"NUL"].iter().any(|d| s.eq_ignore_ascii_case(*d)))
            || matches!(s.len(), 4 if (s[..3].eq_ignore_ascii_case(b"COM") || s[..3].eq_ignore_ascii_case(b"LPT")) && s[3].is_ascii_digit() && s[3] != b'0')
            || s.eq_ignore_ascii_case(b"CONIN$")
            || s.eq_ignore_ascii_case(b"CONOUT$")
    })
}

#[cfg(unix)]
pub(crate) fn open_safe_file(
    path: &Path,
    allow_symlink: bool,
    check_writable_mode: bool,
    max_len: Option<u64>,
) -> io::Result<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let (euid, _) = euid_egid();
    let lmd = std::fs::symlink_metadata(path)?;
    let is_sym = lmd.file_type().is_symlink();
    if is_sym && (!allow_symlink || (lmd.uid() != euid && lmd.uid() != 0)) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "refusing symlinked ignore or git metadata file",
        ));
    }
    let parent_md = path.parent().and_then(|p| {
        std::fs::metadata(if p.as_os_str().is_empty() {
            Path::new(".")
        } else {
            p
        })
        .ok()
    });
    let (p_uid, p_sticky_ww, p_grp_w, p_setgid) =
        parent_md.as_ref().map_or((euid, false, false, false), |pm| {
            (
                pm.uid(),
                (pm.mode() & 0o1002) != 0,
                (pm.mode() & 0o0020) != 0,
                (pm.mode() & 0o2000) != 0,
            )
        });
    let uid_trusted = |uid: u32, check_ancestors: bool| -> bool {
        if uid == euid || uid == 0 {
            return true;
        }
        let parent_ok = if allow_symlink {
            !p_sticky_ww && (!p_grp_w || uid == p_uid)
        } else {
            parent_md.is_some() && !p_sticky_ww && !p_grp_w && uid == p_uid
        };
        parent_ok
            && (!check_ancestors
                || !has_sticky_or_world_writable_ancestor(path))
    };
    if !uid_trusted(lmd.uid(), false) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "refusing untrusted file in shared directory",
        ));
    }
    let flags = if allow_symlink {
        libc::O_NONBLOCK
    } else {
        libc::O_NONBLOCK | libc::O_NOFOLLOW
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)?;
    let md = file.metadata()?;
    if !md.is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if max_len.is_some_and(|cap| md.len() > cap) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "oversized metadata file",
        ));
    }
    if (is_sym && md.uid() != euid && md.uid() != 0)
        || !uid_trusted(md.uid(), true)
        || (check_writable_mode
            && file_mode_untrusted_writable(&md, euid, p_setgid))
    {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "refusing untrusted or writable file",
        ));
    }
    Ok(file)
}

#[cfg(not(unix))]
pub(crate) fn open_safe_file(
    path: &Path,
    allow_symlink: bool,
    _check_writable_mode: bool,
    max_len: Option<u64>,
) -> io::Result<File> {
    if is_windows_device_or_pipe_path(path) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "refusing device or pipe path",
        ));
    }
    let lmd = std::fs::symlink_metadata(path)?;
    if !allow_symlink && lmd.file_type().is_symlink() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "refusing symlinked file",
        ));
    }
    let file = File::open(path)?;
    let md = file.metadata()?;
    if !md.is_file() || max_len.is_some_and(|cap| md.len() > cap) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "path is not a regular bounded file",
        ));
    }
    Ok(file)
}

#[doc(hidden)]
pub fn open_safe_ignore_file(path: &Path) -> io::Result<File> {
    open_safe_file(path, true, false, Some(MAX_IGNORE_FILE_BYTES))
}

pub(crate) fn read_bounded_git_meta(path: &Path) -> io::Result<String> {
    let f = open_safe_file(path, false, true, Some(4096))?;
    let mut s = String::new();
    io::Read::take(f, 4096).read_to_string(&mut s)?;
    Ok(s)
}

pub(crate) fn is_trusted_dir(path: &Path, allow_root: bool) -> bool {
    if cfg!(windows) && is_windows_device_or_pipe_path(path) {
        return false;
    }
    let Ok(md) = std::fs::symlink_metadata(path) else { return false };
    if !md.is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (euid, _) = euid_egid();
        let uid_ok = md.uid() == euid || (allow_root && md.uid() == 0);
        uid_ok
            && (md.mode() & 0o1022) == 0
            && !has_sticky_or_world_writable_ancestor(path)
    }
    #[cfg(not(unix))]
    {
        let _ = allow_root;
        true
    }
}

pub(crate) fn redact_external_ignore_error(err: Error) -> Error {
    match err {
        Error::Partial(errs) => Error::Partial(
            errs.into_iter().map(redact_external_ignore_error).collect(),
        ),
        Error::WithLineNumber { line, err } => Error::WithLineNumber {
            line,
            err: Box::new(redact_external_ignore_error(*err)),
        },
        Error::WithPath { err, .. } => Error::WithPath {
            path: PathBuf::from("<external-git-exclude>"),
            err: Box::new(redact_external_ignore_error(*err)),
        },
        Error::WithDepth { depth, err } => Error::WithDepth {
            depth,
            err: Box::new(redact_external_ignore_error(*err)),
        },
        Error::Glob { .. } => Error::Glob {
            glob: None,
            err: "invalid glob syntax in external ignore file".to_string(),
        },
        other => other,
    }
}

#[cfg(unix)]
#[doc(hidden)]
pub fn has_sticky_or_world_writable_ancestor(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let (euid, _) = euid_egid();
    let check_chain = |start: &Path| -> bool {
        let mut child_uid = std::fs::symlink_metadata(start)
            .map(|m| m.uid())
            .unwrap_or(u32::MAX);
        let mut cur = start.parent();
        while let Some(anc) = cur {
            let probe =
                if anc.as_os_str().is_empty() { Path::new(".") } else { anc };
            if let Ok(m) = std::fs::symlink_metadata(probe) {
                if !m.is_dir() {
                    return true;
                }
                let mode = m.mode();
                if (mode & 0o1022) != 0 {
                    let root_sticky_safe = (mode & 0o1000) != 0
                        && m.uid() == 0
                        && (child_uid == euid || child_uid == 0);
                    if !root_sticky_safe {
                        return true;
                    }
                }
                child_uid = m.uid();
            }
            cur = anc.parent();
        }
        false
    };
    match path.canonicalize() {
        // A path without symlinks or `..` has exactly the canonical
        // ancestors, so only paths that resolve elsewhere need a second walk.
        Ok(canon) => {
            check_chain(&canon)
                || (std::path::absolute(path).ok().as_ref() != Some(&canon)
                    && check_chain(path))
        }
        Err(_) => check_chain(path),
    }
}

#[cfg(not(unix))]
#[doc(hidden)]
pub fn has_sticky_or_world_writable_ancestor(_path: &Path) -> bool {
    false
}

thread_local! {
    /// Files read by the in-progress `build_global_tracked` on this thread.
    static GLOBAL_INPUTS: std::cell::RefCell<Option<Vec<PathBuf>>> =
        const { std::cell::RefCell::new(None) };
}

fn track_global_input(path: &Path) {
    GLOBAL_INPUTS.with_borrow_mut(|inputs| {
        if let Some(inputs) = inputs {
            inputs.push(path.to_path_buf());
        }
    });
}

fn read_observed_ignore_bytes(path: &Path, cap: u64) -> Option<Vec<u8>> {
    track_global_input(path);
    let observe = is_ignore_observer_active();
    let Ok(file) = open_safe_ignore_file(path) else {
        if observe {
            record_observed_ignore_file(path, None);
        }
        return None;
    };
    let mut contents = Vec::new();
    if io::Read::take(file, cap).read_to_end(&mut contents).is_err() {
        if observe {
            record_observed_ignore_file(path, None);
        }
        return None;
    }
    if observe {
        record_observed_ignore_file(path, Some(fnv64_bytes(&contents)));
    }
    Some(contents)
}

fn read_safe_gitconfig(path: &Path) -> Option<Vec<u8>> {
    read_observed_ignore_bytes(path, 4 * 1024 * 1024)
}

/// Return the file path of the global gitignore file evaluated against an
/// optional repository `.git` directory and working tree directory (`gitdir:`,
/// `worktree:`, and `onbranch:` conditional includes), along with every
/// included config path inspected.
pub fn gitconfig_excludes_and_includes_for_repo(
    git_dir: Option<&Path>,
    worktree_dir: Option<&Path>,
) -> (Option<PathBuf>, Vec<PathBuf>) {
    let (excl, inc, _) =
        gitconfig_excludes_and_includes_inner(git_dir, worktree_dir);
    (excl, inc)
}

fn gitconfig_excludes_and_includes_inner(
    git_dir: Option<&Path>,
    worktree_dir: Option<&Path>,
) -> (Option<PathBuf>, Vec<PathBuf>, bool) {
    let _memo = CondTargetScope::enter();
    let derived_wt = worktree_dir.map(Path::to_path_buf).or_else(|| {
        let gd = git_dir?;
        (gd.file_name() == Some(OsStr::new(".git")))
            .then(|| gd.parent().map(Path::to_path_buf))
            .flatten()
    });
    let mut included = Vec::new();
    let mut saw_include_if = false;
    let mut parse_top = |p: PathBuf| -> Option<PathBuf> {
        let data = read_safe_gitconfig(&p)?;
        let (excl, has_if) = parse_excludes_file_bytes(
            &data,
            p.parent(),
            git_dir,
            derived_wt.as_deref(),
            &mut included,
        );
        saw_include_if |= has_if;
        excl
    };
    let global_excl = if let Some(glob_env) = gitconfig_global_env_path() {
        parse_top(glob_env)
    } else {
        gitconfig_home_path()
            .and_then(&mut parse_top)
            .or_else(|| gitconfig_xdg_path().and_then(&mut parse_top))
    };
    let excl = global_excl
        .or_else(|| gitconfig_system_path().and_then(&mut parse_top))
        .or_else(excludes_file_default);
    (excl, included, saw_include_if)
}

/// A non-empty environment variable as a path, or `None` when it is unset or
/// empty.
fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
}

fn gitconfig_global_env_path() -> Option<PathBuf> {
    env_path("GIT_CONFIG_GLOBAL")
}

fn gitconfig_system_path() -> Option<PathBuf> {
    let nosystem = std::env::var_os("GIT_CONFIG_NOSYSTEM").is_some_and(|v| {
        let s = v.to_string_lossy();
        !["", "0", "false", "no", "off"]
            .iter()
            .any(|f| s.eq_ignore_ascii_case(f))
    });
    if nosystem {
        return None;
    }
    Some(
        env_path("GIT_CONFIG_SYSTEM")
            .unwrap_or_else(|| PathBuf::from("/etc/gitconfig")),
    )
}

fn gitconfig_home_path() -> Option<PathBuf> {
    Some(home_dir()?.join(".gitconfig"))
}

fn xdg_config_home() -> Option<PathBuf> {
    env_path("XDG_CONFIG_HOME")
        .or_else(|| home_dir().map(|p| p.join(".config")))
}

fn gitconfig_xdg_path() -> Option<PathBuf> {
    xdg_config_home().map(|x| x.join("git/config"))
}

fn excludes_file_default() -> Option<PathBuf> {
    xdg_config_home().map(|x| x.join("git/ignore"))
}

#[inline]
fn decode_git_ini_escape(esc: char) -> Option<char> {
    match esc {
        '\\' => Some('\\'),
        '"' => Some('"'),
        'n' => Some('\n'),
        't' => Some('\t'),
        'b' => Some('\x08'),
        _ => None,
    }
}

#[inline]
fn is_unquoted_windows_raw_path(trimmed: &str) -> bool {
    if !cfg!(windows) || trimmed.contains('"') {
        return false;
    }
    let b = trimmed.as_bytes();
    (b.len() >= 4
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && b[2] == b'\\'
        && b[3] != b'\\')
        || (b.len() >= 3 && b[0] == b'~' && b[1] == b'\\' && b[2] != b'\\')
}

fn parse_ini_value_token(raw_rhs: &str) -> Option<String> {
    let trimmed = raw_rhs.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    if is_unquoted_windows_raw_path(trimmed) {
        let end = trimmed.find(['#', ';']).unwrap_or(trimmed.len());
        let s = trimmed[..end].trim_end();
        return (!s.is_empty()).then(|| s.to_owned());
    }
    let mut out = String::new();
    let mut chars = trimmed.chars();
    let mut in_quote = false;
    let mut saw_any_token = false;
    let mut last_keep_len = 0usize;
    while let Some(c) = chars.next() {
        if c == '\\' {
            out.push(chars.next().and_then(decode_git_ini_escape)?);
            saw_any_token = true;
            last_keep_len = out.len();
        } else if c == '"' {
            in_quote = !in_quote;
            saw_any_token = true;
            last_keep_len = out.len();
        } else if !in_quote && (c == '#' || c == ';') {
            break;
        } else if !in_quote && c.is_whitespace() {
            if saw_any_token {
                out.push(c);
            }
        } else {
            out.push(c);
            saw_any_token = true;
            last_keep_len = out.len();
        }
    }
    if in_quote || !saw_any_token {
        return None;
    }
    out.truncate(last_keep_len);
    Some(out)
}

fn for_each_gitconfig_line(
    data: &[u8],
    mut f: impl FnMut(&str) -> bool,
) -> bool {
    let mut cur = Vec::new();
    let (mut in_quote, mut in_comment, mut escaped, mut i) =
        (false, false, false, 0);
    let mut emit = |buf: &mut Vec<u8>| -> bool {
        let stop = std::str::from_utf8(buf).ok().is_some_and(&mut f);
        buf.clear();
        stop
    };
    while i < data.len() {
        let b = data[i];
        let nl = if b == b'\n' {
            1
        } else if b == b'\r' && data.get(i + 1) == Some(&b'\n') {
            2
        } else {
            0
        };
        if nl > 0 {
            if !in_comment && escaped {
                if cur.last() == Some(&b'\\') {
                    cur.pop();
                }
                escaped = false;
            } else {
                if emit(&mut cur) {
                    return true;
                }
                (in_quote, in_comment, escaped) = (false, false, false);
            }
            i += nl;
            continue;
        }
        cur.push(b);
        if !in_comment {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quote = !in_quote;
            } else if !in_quote && (b == b'#' || b == b';') {
                in_comment = true;
            }
        }
        i += 1;
    }
    !cur.is_empty() && emit(&mut cur)
}

#[inline]
fn wm_fold(c: char, case_fold: bool) -> char {
    if case_fold { c.to_ascii_lowercase() } else { c }
}

#[inline]
fn next_utf8_char(s: &str, idx: usize) -> (char, usize) {
    let b = s.as_bytes()[idx];
    if b < 0x80 {
        (b as char, 1)
    } else {
        let c = s[idx..].chars().next().unwrap();
        (c, c.len_utf8())
    }
}

fn wm_posix_class_matches(
    name: &[u8],
    ch: char,
    case_fold: bool,
) -> Option<bool> {
    Some(match name {
        b"alnum" => ch.is_ascii_alphanumeric(),
        b"alpha" => ch.is_ascii_alphabetic(),
        b"blank" => ch == ' ' || ch == '\t',
        b"cntrl" => ch.is_ascii_control(),
        b"digit" => ch.is_ascii_digit(),
        b"graph" => ch.is_ascii_graphic(),
        b"lower" => {
            if case_fold {
                ch.is_ascii_alphabetic()
            } else {
                ch.is_ascii_lowercase()
            }
        }
        b"print" => ch == ' ' || ch.is_ascii_graphic(),
        b"punct" => ch.is_ascii_punctuation(),
        b"space" => ch.is_ascii_whitespace(),
        b"upper" => {
            if case_fold {
                ch.is_ascii_alphabetic()
            } else {
                ch.is_ascii_uppercase()
            }
        }
        b"xdigit" => ch.is_ascii_hexdigit(),
        _ => return None,
    })
}

fn wm_match_bracket(
    p: &str,
    tc_raw: char,
    case_fold: bool,
) -> Result<(bool, usize), ()> {
    let pb = p.as_bytes();
    if pb.is_empty() {
        return Err(());
    }
    let negated = matches!(pb[0], b'!' | b'^');
    let mut i = usize::from(negated);
    let tc = wm_fold(tc_raw, case_fold);
    let (mut matched, mut prev_ch, mut first) = (false, None, true);

    while i < pb.len() {
        if pb[i] == b']' && !first {
            let ok =
                tc_raw != '/' && (if negated { !matched } else { matched });
            return Ok((ok, i + 1));
        }
        first = false;

        if pb[i] == b'['
            && pb.get(i + 1) == Some(&b':')
            && let Some(ec) = (i + 2..pb.len().saturating_sub(1))
                .take_while(|&j| pb[j] != b']')
                .find(|&j| pb[j] == b':' && pb[j + 1] == b']')
        {
            matched |= wm_posix_class_matches(&pb[i + 2..ec], tc, case_fold)
                .ok_or(())?;
            prev_ch = None;
            i = ec + 2;
            continue;
        }

        if pb[i] == b'-'
            && prev_ch.is_some()
            && i + 1 < pb.len()
            && pb[i + 1] != b']'
        {
            let lo = wm_fold(prev_ch.take().unwrap(), case_fold);
            i += 1 + usize::from(pb[i + 1] == b'\\');
            if i >= pb.len() {
                return Err(());
            }
            let (hi_raw, w) = next_utf8_char(p, i);
            let hi = wm_fold(hi_raw, case_fold);
            matched |= lo <= hi && lo <= tc && tc <= hi;
            i += w;
            continue;
        }

        if pb[i] == b'\\' {
            i += 1;
            if i >= pb.len() {
                return Err(());
            }
        }
        let (lit, w) = next_utf8_char(p, i);
        matched |= wm_fold(lit, case_fold) == tc;
        prev_ch = Some(lit);
        i += w;
    }
    Err(())
}

fn git_wildmatch(pat: &str, text: &str, case_fold: bool) -> bool {
    let (pb, tb) = (pat.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut starstar): (
        Option<(usize, usize)>,
        Option<(usize, usize)>,
    ) = (None, None);

    loop {
        if pi < pb.len() {
            if pb[pi] == b'*' {
                let at_seg_start = pi == 0 || pb[pi - 1] == b'/';
                let k = pb[pi..].iter().take_while(|&&b| b == b'*').count();
                if k >= 2
                    && at_seg_start
                    && (pi + k == pb.len() || pb[pi + k] == b'/')
                {
                    if pi + k == pb.len() {
                        return true;
                    }
                    pi += k + 1;
                    star = None;
                    starstar = Some((pi, ti));
                    continue;
                }
                pi += k;
                if pi == pb.len() {
                    if memchr::memchr(b'/', &tb[ti..]).is_none() {
                        return true;
                    }
                } else {
                    star = Some((pi, ti));
                    continue;
                }
            } else {
                if ti == tb.len() {
                    return false;
                }
                let (tc, tw) = next_utf8_char(text, ti);
                match pb[pi] {
                    b'?' if tc != '/' => {
                        pi += 1;
                        ti += tw;
                        continue;
                    }
                    b'?' => {}
                    b'[' => {
                        match wm_match_bracket(&pat[pi + 1..], tc, case_fold) {
                            Ok((true, consumed)) => {
                                pi += 1 + consumed;
                                ti += tw;
                                continue;
                            }
                            Ok((false, _)) => {}
                            Err(()) => return false,
                        }
                    }
                    b'\\' => {
                        if pi + 1 >= pb.len() {
                            return false;
                        }
                        let (pc, pw) = next_utf8_char(pat, pi + 1);
                        if wm_fold(pc, case_fold) == wm_fold(tc, case_fold) {
                            pi += 1 + pw;
                            ti += tw;
                            continue;
                        }
                    }
                    _ => {
                        let (pc, pw) = next_utf8_char(pat, pi);
                        if wm_fold(pc, case_fold) == wm_fold(tc, case_fold) {
                            pi += pw;
                            ti += tw;
                            continue;
                        }
                    }
                }
            }
        } else if ti == tb.len() {
            return true;
        }

        if let Some((spi, sti)) = star
            && sti < tb.len()
            && tb[sti] != b'/'
        {
            let (_, tw) = next_utf8_char(text, sti);
            pi = spi;
            ti = sti + tw;
            star = Some((spi, ti));
            continue;
        }
        if let Some((ss_pi, ss_ti)) = starstar
            && let Some(rel_slash) = memchr::memchr(b'/', &tb[ss_ti..])
        {
            let next_ti = ss_ti + rel_slash + 1;
            (pi, ti, star, starstar) =
                (ss_pi, next_ti, None, Some((ss_pi, next_ti)));
            continue;
        }
        return false;
    }
}

fn escape_wildmatch_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        if matches!(c, '\\' | '*' | '?' | '[') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[inline]
fn strip_windows_verbatim_slash(s: &str) -> String {
    if let Some(unc) =
        s.strip_prefix("//?/UNC/").or_else(|| s.strip_prefix("//?/unc/"))
    {
        return format!("//{unc}");
    }
    if let Some(rest) = s.strip_prefix("//?/")
        && rest.as_bytes().get(1) == Some(&b':')
    {
        return rest.to_owned();
    }
    s.to_owned()
}

#[inline]
fn normalize_git_cond_path(raw: &str) -> String {
    if cfg!(windows) {
        strip_windows_verbatim_slash(&raw.replace('\\', "/"))
    } else {
        raw.to_owned()
    }
}

fn match_git_path_glob(
    raw_pat: &str,
    is_ci: bool,
    base_dir: Option<&Path>,
    target_dir: &Path,
    allow_symlink_pwd: bool,
) -> bool {
    if raw_pat.is_empty() {
        return false;
    }
    let esc_dir = |p: &Path| {
        escape_wildmatch_literal(&normalize_git_cond_path(
            &p.to_string_lossy(),
        ))
    };
    let norm_raw = normalize_git_cond_path(raw_pat);
    let mut pat = if norm_raw == "~" || norm_raw.starts_with("~/") {
        let Some(home) = home_dir() else { return false };
        format!(
            "{}{}",
            esc_dir(&home),
            norm_raw.strip_prefix('~').unwrap_or("")
        )
    } else if let Some(rel) = norm_raw.strip_prefix("./") {
        match base_dir {
            Some(bd) => format!("{}/{rel}", esc_dir(bd)),
            None => format!("**/{rel}"),
        }
    } else if norm_raw.starts_with('/')
        || (cfg!(windows) && norm_raw.as_bytes().get(1) == Some(&b':'))
    {
        norm_raw.clone()
    } else {
        format!("**/{norm_raw}")
    };
    if norm_raw.ends_with('/') {
        pat.push_str("**");
    }
    with_cond_targets(target_dir, allow_symlink_pwd, |cands| {
        cands.iter().any(|cand| {
            let cand_s = normalize_git_cond_path(&cand.to_string_lossy());
            git_wildmatch(&pat, cand_s.trim_end_matches('/'), is_ci)
        })
    })
}

/// `(target_dir, allow_symlink_pwd, spellings to match)`.
type CondTarget = (PathBuf, bool, Vec<PathBuf>);

thread_local! {
    /// Spellings of each `includeIf` target directory, memoized while one
    /// top-level gitconfig evaluation is in progress.
    static COND_TARGETS: std::cell::RefCell<Option<Vec<CondTarget>>> =
        const { std::cell::RefCell::new(None) };
}

/// Enables `COND_TARGETS` memoization until dropped.
struct CondTargetScope;

impl CondTargetScope {
    fn enter() -> Self {
        COND_TARGETS.set(Some(Vec::new()));
        Self
    }
}

impl Drop for CondTargetScope {
    fn drop(&mut self) {
        COND_TARGETS.set(None);
    }
}

fn with_cond_targets<R>(
    target_dir: &Path,
    allow_symlink_pwd: bool,
    f: impl FnOnce(&[PathBuf]) -> R,
) -> R {
    let compute = || {
        let canon = target_dir
            .canonicalize()
            .unwrap_or_else(|_| target_dir.to_path_buf());
        let alias = allow_symlink_pwd
            .then(|| symlink_pwd_cache_salt(&canon))
            .flatten()
            .filter(|alias| *alias != canon);
        std::iter::once(canon).chain(alias).collect::<Vec<_>>()
    };
    COND_TARGETS.with_borrow_mut(|memo| {
        let Some(memo) = memo else { return f(&compute()) };
        let key = |(p, a, _): &CondTarget| {
            p == target_dir && *a == allow_symlink_pwd
        };
        if !memo.iter().any(key) {
            memo.push((
                target_dir.to_path_buf(),
                allow_symlink_pwd,
                compute(),
            ));
        }
        f(&memo.iter().find(|t| key(t)).unwrap().2)
    })
}

#[cfg(not(target_os = "linux"))]
fn verified_logical_pwd() -> Option<PathBuf> {
    let pwd = PathBuf::from(std::env::var_os("PWD")?);
    if !pwd.is_absolute() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let pm = std::fs::metadata(&pwd).ok()?;
        let cm = std::fs::metadata(".").ok()?;
        (pm.dev() == cm.dev() && pm.ino() == cm.ino()).then_some(pwd)
    }
    #[cfg(not(unix))]
    {
        (pwd.canonicalize().ok()
            == std::env::current_dir()
                .ok()
                .and_then(|c| c.canonicalize().ok()))
        .then_some(pwd)
    }
}

fn normalize_lexical_path(p: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Returns a symlink-spelled `$PWD` cache-key salt iff `$PWD` is a verified
/// symlink alias covering `canon_root`.
#[doc(hidden)]
pub fn symlink_pwd_cache_salt(canon_root: &Path) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        use std::cell::RefCell;
        use std::ffi::OsString;
        use std::os::unix::fs::MetadataExt;
        thread_local! {
            static CACHE: RefCell<Option<(OsString, PathBuf, Option<PathBuf>)>> =
                const { RefCell::new(None) };
        }
        let raw_pwd = std::env::var_os("PWD")?;
        if !Path::new(&raw_pwd).is_absolute() {
            return None;
        }
        let real_cwd = std::env::current_dir().ok()?;
        return CACHE.with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot
                .as_ref()
                .is_none_or(|(cp, cc, _)| *cp != raw_pwd || *cc != real_cwd)
            {
                let pwd_path = Path::new(&raw_pwd);
                let norm_pwd = normalize_lexical_path(pwd_path);
                let alias = if norm_pwd == real_cwd {
                    None
                } else {
                    std::fs::metadata(pwd_path)
                        .ok()
                        .zip(std::fs::metadata(&real_cwd).ok())
                        .filter(|(pm, cm)| {
                            pm.dev() == cm.dev() && pm.ino() == cm.ino()
                        })
                        .map(|_| norm_pwd)
                };
                *slot = Some((raw_pwd, real_cwd.clone(), alias));
            }
            let norm_alias = slot.as_ref()?.2.as_ref()?;
            let rel = canon_root.strip_prefix(&real_cwd).ok()?;
            Some(normalize_lexical_path(&norm_alias.join(rel)))
        });
    }
    #[cfg(not(target_os = "linux"))]
    {
        let logical_pwd = verified_logical_pwd()?;
        let norm_pwd = normalize_lexical_path(&logical_pwd);
        let canon_pwd = logical_pwd.canonicalize().ok()?;
        if norm_pwd == canon_pwd {
            return None;
        }
        let rel = canon_root.strip_prefix(&canon_pwd).ok()?;
        Some(normalize_lexical_path(&norm_pwd.join(rel)))
    }
}

fn decode_reftable_varint(buf: &[u8], pos: &mut usize) -> Option<usize> {
    let mut b = *buf.get(*pos)?;
    *pos += 1;
    let mut val = (b & 0x7f) as usize;
    while (b & 0x80) != 0 {
        b = *buf.get(*pos)?;
        *pos += 1;
        val = val.checked_add(1)?.checked_shl(7)? | ((b & 0x7f) as usize);
    }
    Some(val)
}

fn resolve_reftable_head_branch(gd: &Path) -> Option<String> {
    let rt_dir = gd.join("reftable");
    let list_bytes =
        read_observed_ignore_bytes(&rt_dir.join("tables.list"), 64 * 1024)?;
    for tbl_line in std::str::from_utf8(&list_bytes).ok()?.lines().rev() {
        let tbl_name = tbl_line.trim();
        if tbl_name.is_empty()
            || tbl_name.contains(['/', '\\'])
            || tbl_name.contains("..")
        {
            continue;
        }
        let Some(buf) =
            read_observed_ignore_bytes(&rt_dir.join(tbl_name), 256 * 1024)
        else {
            continue;
        };
        if buf.len() < 28 || &buf[0..4] != b"REFT" {
            continue;
        }
        let (hdr_len, oid_len) = match buf[4] {
            1 => (24usize, 20usize),
            2 if buf.len() >= 32 => {
                (28usize, if &buf[24..28] == b"s256" { 32 } else { 20 })
            }
            _ => continue,
        };
        if buf.get(hdr_len) != Some(&b'r') || buf.len() < hdr_len + 4 {
            continue;
        }
        let blk_len = ((buf[hdr_len + 1] as usize) << 16)
            | ((buf[hdr_len + 2] as usize) << 8)
            | (buf[hdr_len + 3] as usize);
        let blk_end = (hdr_len + blk_len).min(buf.len());
        let mut pos = hdr_len + 4;
        let mut prev_name: Vec<u8> = Vec::new();
        while pos < blk_end {
            let (Some(pfx_len), Some(suf_and_type)) = (
                decode_reftable_varint(&buf, &mut pos),
                decode_reftable_varint(&buf, &mut pos),
            ) else {
                break;
            };
            let (suf_len, val_type) = (suf_and_type >> 3, suf_and_type & 0x7);
            if pfx_len > prev_name.len() || pos + suf_len > blk_end {
                break;
            }
            prev_name.truncate(pfx_len);
            prev_name.extend_from_slice(&buf[pos..pos + suf_len]);
            pos += suf_len;
            if prev_name.as_slice() > &b"HEAD"[..]
                || decode_reftable_varint(&buf, &mut pos).is_none()
            {
                break;
            }
            if prev_name.as_slice() == b"HEAD" {
                if val_type == 0x3 {
                    let tlen = decode_reftable_varint(&buf, &mut pos)?;
                    if pos + tlen > blk_end {
                        return None;
                    }
                    return std::str::from_utf8(&buf[pos..pos + tlen])
                        .ok()?
                        .strip_prefix("refs/heads/")
                        .map(str::to_owned);
                }
                return None;
            }
            let skip = match val_type {
                0x0 => 0,
                0x1 => oid_len,
                0x2 => 2 * oid_len,
                0x3 => match decode_reftable_varint(&buf, &mut pos) {
                    Some(n) => n,
                    None => break,
                },
                _ => break,
            };
            if pos + skip > blk_end {
                break;
            }
            pos += skip;
        }
    }
    None
}

fn parse_git_section_header(line: &str) -> Option<(String, Option<String>)> {
    let after_open = line.strip_prefix('[')?;
    let mut chars = after_open.char_indices();
    let mut in_quotes = false;
    let mut close_idx = None;
    while let Some((idx, c)) = chars.next() {
        if in_quotes {
            if c == '\\' {
                let _ = chars.next();
            } else if c == '"' {
                in_quotes = false;
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == ']' {
            close_idx = Some(idx);
            break;
        }
    }
    let end = close_idx?;
    let rest = after_open[end + 1..].trim();
    if !rest.is_empty() && !rest.starts_with('#') && !rest.starts_with(';') {
        return None;
    }
    let inside = after_open[..end].trim();
    if let Some(q_start) = inside.find('"') {
        let sec = inside[..q_start].trim().to_ascii_lowercase();
        let mut sub = String::new();
        let mut sc = inside[q_start + 1..].chars();
        let mut closed = false;
        while let Some(c) = sc.next() {
            if c == '\\' {
                if let Some(esc) = sc.next() {
                    sub.push(esc);
                }
            } else if c == '"' {
                closed = true;
                break;
            } else {
                sub.push(c);
            }
        }
        if !closed || !sc.as_str().trim().is_empty() {
            return None;
        }
        return Some((sec, Some(sub)));
    }
    if let Some((sec_part, sub_part)) = inside.split_once('.') {
        let (sec, sub) =
            (sec_part.trim().to_ascii_lowercase(), sub_part.trim());
        return (!sec.is_empty() && !sub.is_empty())
            .then(|| (sec, Some(sub.to_owned())));
    }
    let mut parts = inside.split_whitespace();
    let sec = parts.next().unwrap_or("").to_ascii_lowercase();
    Some((sec, parts.next().map(str::to_owned)))
}

pub(crate) fn has_enclosing_git_repo_above(wt_dir: &Path) -> bool {
    let mut cur = wt_dir.parent();
    while let Some(anc) = cur {
        if std::fs::symlink_metadata(anc.join(".git")).is_ok()
            || std::fs::symlink_metadata(anc.join(".jj")).is_ok()
        {
            return true;
        }
        cur = anc.parent();
    }
    false
}

#[inline]
pub(crate) fn is_valid_git_head_content(raw: &str) -> bool {
    let Some(first) = raw.lines().next() else { return false };
    let h = first.trim_end_matches('\r').trim();
    h.starts_with("ref:")
        || (matches!(h.len(), 40 | 64)
            && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[doc(hidden)]
pub fn has_valid_git_head(gitdir: &Path) -> bool {
    read_bounded_git_meta(&gitdir.join("HEAD"))
        .is_ok_and(|s| is_valid_git_head_content(&s))
}

#[inline]
pub(crate) fn parse_dot_git_gitdir(raw: &str) -> Option<&str> {
    raw.lines()
        .next()?
        .trim_end_matches('\r')
        .strip_prefix("gitdir:")
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

#[doc(hidden)]
pub fn worktree_backpointer_allows(wt_gitdir: &Path, dot_git: &Path) -> bool {
    let back_file = wt_gitdir.join("gitdir");
    let Ok(fm) = std::fs::symlink_metadata(&back_file) else {
        let Some(wt_dir) = dot_git.parent() else { return false };
        let (Ok(wt_canon), Ok(rg_canon)) =
            (wt_dir.canonicalize(), wt_gitdir.canonicalize())
        else {
            return false;
        };
        if rg_canon.file_name().is_none()
            || rg_canon.file_name() != wt_canon.file_name()
        {
            return false;
        }
        let Some(main_repo) = rg_canon
            .parent()
            .filter(|p| p.file_name() == Some(OsStr::new("worktrees")))
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
        else {
            return false;
        };
        let Some(gd_val) =
            read_observed_ignore_bytes(dot_git, 4096).and_then(|b| {
                std::str::from_utf8(&b)
                    .ok()
                    .and_then(parse_dot_git_gitdir)
                    .map(str::to_owned)
            })
        else {
            return false;
        };
        if wt_canon.parent() == main_repo.parent() {
            return !has_enclosing_git_repo_above(&wt_canon)
                && !Path::new(&gd_val).is_absolute();
        }
        return wt_canon.parent() == Some(main_repo)
            && !has_enclosing_git_repo_above(main_repo)
            && std::fs::symlink_metadata(main_repo.join(".gitignore"))
                .is_err();
    };
    if !fm.is_file() || fm.len() > 4096 {
        return false;
    }
    let Some(bytes) = read_observed_ignore_bytes(&back_file, 4096) else {
        return false;
    };
    let Some(trimmed) = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|s| s.lines().next())
        .map(|l| l.trim_end_matches('\r').trim())
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let raw = Path::new(trimmed);
    let resolved = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        wt_gitdir.join(raw)
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (Ok(dm), Ok(bm)) = (
            std::fs::symlink_metadata(dot_git),
            std::fs::symlink_metadata(&resolved),
        ) else {
            return false;
        };
        bm.is_file() && bm.dev() == dm.dev() && bm.ino() == dm.ino()
    }
    #[cfg(not(unix))]
    {
        resolved.is_file()
            && resolved.canonicalize().ok() == dot_git.canonicalize().ok()
    }
}

/// Validates a Git linked-worktree `commondir` pointer at `real_git_dir`.
/// Returns `Ok((commondir_canon, real_git_dir_canon))`, `Err(true)` if
/// `<real_git_dir>/commondir` is absent, or `Err(false)` if invalid/untrusted.
pub(crate) fn verify_linked_worktree_dirs(
    real_git_dir: &Path,
    worktree_dir: Option<&Path>,
) -> Result<(PathBuf, PathBuf), bool> {
    let commondir_file = real_git_dir.join("commondir");
    let observe = is_ignore_observer_active();
    let commondir_raw = match read_bounded_git_meta(&commondir_file) {
        Ok(s) => {
            if observe {
                record_observed_ignore_file(
                    &commondir_file,
                    Some(fnv64_bytes(s.as_bytes())),
                );
            }
            s
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if observe {
                record_observed_ignore_file(&commondir_file, None);
            }
            return Err(true);
        }
        Err(_) => return Err(false),
    };
    let Some(cd_trimmed) = commondir_raw
        .lines()
        .next()
        .map(|l| l.trim_end_matches('\r').trim())
        .filter(|s| !s.is_empty())
    else {
        return Err(false);
    };
    let cd_path = Path::new(cd_trimmed);
    let raw_cd = if cd_path.is_absolute() {
        cd_path.to_path_buf()
    } else {
        real_git_dir.join(cd_path)
    };
    let (Ok(rg), Ok(cd)) =
        (real_git_dir.canonicalize(), raw_cd.canonicalize())
    else {
        return Err(false);
    };
    let shape_ok = rg.parent().is_some_and(|wt| {
        wt.file_name() == Some(OsStr::new("worktrees"))
            && wt.parent() == Some(cd.as_path())
    }) && (cd.file_name() == Some(OsStr::new(".git"))
        || cd.join("HEAD").is_file());
    if !shape_ok || !is_trusted_dir(&cd, true) || !is_trusted_dir(&rg, true) {
        return Err(false);
    }
    if let Some(wt_dir) = worktree_dir {
        if !worktree_backpointer_allows(&rg, &wt_dir.join(".git")) {
            return Err(false);
        }
    }
    Ok((cd, rg))
}

fn visit_gitconfig<F>(
    data: &[u8],
    base_dir: Option<&Path>,
    git_dir: Option<&Path>,
    worktree_dir: Option<&Path>,
    depth: u8,
    allow_hasconfig: bool,
    saw_include_if: &mut bool,
    included_out: &mut Vec<PathBuf>,
    on_entry: &mut F,
) -> bool
where
    F: FnMut(&str, Option<&str>, &str, &str) -> bool,
{
    let mut section = String::new();
    let mut subsection: Option<String> = None;
    let mut includes_seen = 0u8;

    for_each_gitconfig_line(data, |ls| {
        let line = ls.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            return false;
        }
        if line.starts_with('[') {
            if let Some((sec, sub)) = parse_git_section_header(line) {
                if sec == "includeif" {
                    *saw_include_if = true;
                }
                section = sec;
                subsection = sub;
            } else {
                section.clear();
                subsection = None;
            }
            return false;
        }
        let Some((lhs, rhs)) = line.split_once('=') else { return false };
        let key = lhs.trim();
        if depth < 8
            && includes_seen < 32
            && key.eq_ignore_ascii_case("path")
            && (section == "include"
                || (section == "includeif"
                    && subsection.as_deref().is_some_and(|c| {
                        (allow_hasconfig || !c.starts_with("hasconfig:"))
                            && include_if_condition_matches(
                                c,
                                base_dir,
                                git_dir,
                                worktree_dir,
                                included_out,
                            )
                    })))
        {
            let Some(val) =
                parse_ini_value_token(rhs).filter(|v| !v.is_empty())
            else {
                return false;
            };
            includes_seen += 1;
            let expanded = PathBuf::from(expand_tilde(&val));
            let inc_p = if expanded.is_absolute() {
                expanded
            } else {
                base_dir
                    .map_or_else(|| expanded.clone(), |bd| bd.join(&expanded))
            };
            if !included_out.contains(&inc_p) {
                included_out.push(inc_p.clone());
            }
            if let Some(inc_bytes) = read_safe_gitconfig(&inc_p)
                && visit_gitconfig(
                    &inc_bytes,
                    inc_p.parent(),
                    git_dir,
                    worktree_dir,
                    depth + 1,
                    allow_hasconfig,
                    saw_include_if,
                    included_out,
                    on_entry,
                )
            {
                return true;
            }
            false
        } else {
            on_entry(&section, subsection.as_deref(), key, rhs)
        }
    })
}

fn repo_remote_urls_match(
    gd: &Path,
    worktree_dir: Option<&Path>,
    raw_pat: &str,
    included_out: &mut Vec<PathBuf>,
) -> bool {
    let mut cfg_paths = Vec::with_capacity(6);
    if let Some(sys_p) = gitconfig_system_path() {
        cfg_paths.push(sys_p);
    }
    if let Some(glob_env) = gitconfig_global_env_path() {
        cfg_paths.push(glob_env);
    } else {
        if let Some(xdg_p) = gitconfig_xdg_path() {
            cfg_paths.push(xdg_p);
        }
        if let Some(home_p) = gitconfig_home_path() {
            cfg_paths.push(home_p);
        }
    }
    if let Ok((common_gd, _)) = verify_linked_worktree_dirs(gd, worktree_dir) {
        let common_cfg = common_gd.join("config");
        if !cfg_paths.contains(&common_cfg) {
            cfg_paths.push(common_cfg);
        }
    }
    let repo_cfg = gd.join("config");
    if !cfg_paths.contains(&repo_cfg) {
        cfg_paths.push(repo_cfg);
    }
    for cfg_p in cfg_paths {
        let Some(bytes) = read_safe_gitconfig(&cfg_p) else { continue };
        let mut unused_if = false;
        if visit_gitconfig(
            &bytes,
            cfg_p.parent(),
            Some(gd),
            worktree_dir,
            0,
            false,
            &mut unused_if,
            included_out,
            &mut |sec, sub, key, rhs| {
                sec == "remote"
                    && sub.is_some_and(|s| !s.is_empty())
                    && key.eq_ignore_ascii_case("url")
                    && parse_ini_value_token(rhs)
                        .is_some_and(|v| git_wildmatch(raw_pat, &v, false))
            },
        ) {
            return true;
        }
    }
    false
}

fn include_if_condition_matches(
    cond: &str,
    base_dir: Option<&Path>,
    git_dir: Option<&Path>,
    worktree_dir: Option<&Path>,
    included_out: &mut Vec<PathBuf>,
) -> bool {
    // `gitdir:`/`gitdir/i:` and `worktree:`/`worktree/i:` differ only in
    // which directory they inspect and whether matching folds case.
    for (prefix, fold, dir, gitdir_kind) in [
        ("gitdir:", false, git_dir, true),
        ("gitdir/i:", true, git_dir, true),
        ("worktree:", false, worktree_dir, false),
        ("worktree/i:", true, worktree_dir, false),
    ] {
        if let Some(p) = cond.strip_prefix(prefix) {
            return dir.is_some_and(|d| {
                match_git_path_glob(p, fold, base_dir, d, gitdir_kind)
            });
        }
    }
    if let Some(raw_pat) = cond.strip_prefix("onbranch:") {
        if raw_pat.is_empty() {
            return false;
        }
        let Some(gd) = git_dir else { return false };
        let Some(head_bytes) =
            read_observed_ignore_bytes(&gd.join("HEAD"), 4096)
        else {
            return false;
        };
        let raw_branch = std::str::from_utf8(&head_bytes)
            .ok()
            .and_then(|s| s.lines().next())
            .and_then(|l| {
                l.trim_end_matches('\r').strip_prefix("ref: refs/heads/")
            });
        let branch = match raw_branch {
            Some(".invalid") => resolve_reftable_head_branch(gd),
            Some(b) if !b.is_empty() => Some(b.to_owned()),
            _ => None,
        };
        let Some(branch) = branch.filter(|b| !b.is_empty()) else {
            return false;
        };
        let mut pat = raw_pat.to_owned();
        if raw_pat.ends_with('/') {
            pat.push_str("**");
        }
        return git_wildmatch(&pat, &branch, false);
    }
    if let Some(raw_pat) = cond.strip_prefix("hasconfig:remote.*.url:") {
        return !raw_pat.is_empty()
            && git_dir.is_some_and(|gd| {
                repo_remote_urls_match(gd, worktree_dir, raw_pat, included_out)
            });
    }
    false
}

fn parse_excludes_file_bytes(
    data: &[u8],
    base_dir: Option<&Path>,
    git_dir: Option<&Path>,
    worktree_dir: Option<&Path>,
    included_out: &mut Vec<PathBuf>,
) -> (Option<PathBuf>, bool) {
    let (mut resolved, mut saw_include_if) = (None, false);
    visit_gitconfig(
        data,
        base_dir,
        git_dir,
        worktree_dir,
        0,
        true,
        &mut saw_include_if,
        included_out,
        &mut |sec, sub, key, rhs| {
            if (sec.is_empty() || sec == "core")
                && sub.is_none()
                && key.eq_ignore_ascii_case("excludesfile")
                && let Some(val) = parse_ini_value_token(rhs)
            {
                resolved = (!val.is_empty())
                    .then(|| PathBuf::from(expand_tilde(&val)));
            }
            false
        },
    );
    (resolved, saw_include_if)
}

#[cfg(test)]
fn parse_excludes_file(data: &[u8]) -> Option<PathBuf> {
    let mut unused = Vec::new();
    parse_excludes_file_bytes(data, None, None, None, &mut unused).0
}

/// Expands a leading `~` in file paths to `$HOME`.
fn expand_tilde(path: &str) -> String {
    let Some(rest) = path.strip_prefix('~') else {
        return path.to_string();
    };
    if !rest.is_empty() && !rest.starts_with(std::path::is_separator) {
        return path.to_string();
    }
    match home_dir() {
        None => path.to_string(),
        Some(home) => format!("{}{rest}", home.to_string_lossy()),
    }
}

fn home_dir() -> Option<PathBuf> {
    #![allow(deprecated)]
    std::env::home_dir()
}

#[cfg(test)]
mod tests {
    use std::{io::ErrorKind, path::Path};

    use super::{Gitignore, GitignoreBuilder};
    use crate::tests::TempDir;

    fn gi_from_str<P: AsRef<Path>>(root: P, s: &str) -> Gitignore {
        let mut builder = GitignoreBuilder::new(root);
        builder.add_str(None, s).unwrap();
        builder.build().unwrap()
    }

    #[test]
    fn invalid_utf8_preserves_later_patterns() {
        let td = TempDir::new().unwrap();
        let path = td.path().join(".gitignore");
        std::fs::write(
            &path,
            b"\xef\xbb\xbfbefore\r\n\xff\xfe\r\nafter\r\nspace\\ \r\nlast",
        )
        .unwrap();
        let mut builder = GitignoreBuilder::new(td.path());
        let err = builder.add(&path).unwrap();
        assert!(err.to_string().contains("line 2"));
        assert_eq!(err.io_error().unwrap().kind(), ErrorKind::InvalidData);
        let gi = builder.build().unwrap();
        assert!(gi.matched("before", false).is_ignore());
        assert!(gi.matched("after", false).is_ignore());
        assert!(gi.matched("space ", false).is_ignore());
        assert!(gi.matched("last", false).is_ignore());
    }

    macro_rules! ignored {
        ($name:ident, $root:expr, $gi:expr, $path:expr) => {
            ignored!($name, $root, $gi, $path, false);
        };
        ($name:ident, $root:expr, $gi:expr, $path:expr, $is_dir:expr) => {
            #[test]
            fn $name() {
                let gi = gi_from_str($root, $gi);
                assert!(gi.matched($path, $is_dir).is_ignore());
            }
        };
    }

    macro_rules! not_ignored {
        ($name:ident, $root:expr, $gi:expr, $path:expr) => {
            not_ignored!($name, $root, $gi, $path, false);
        };
        ($name:ident, $root:expr, $gi:expr, $path:expr, $is_dir:expr) => {
            #[test]
            fn $name() {
                let gi = gi_from_str($root, $gi);
                assert!(!gi.matched($path, $is_dir).is_ignore());
            }
        };
    }

    const ROOT: &'static str = "/home/foobar/rust/rg";

    // See: https://github.com/BurntSushi/ripgrep/issues/1764
    #[test]
    fn root_directory() {
        for root in ["/home/andrew/foo", "src/foo", "./src/foo"] {
            let gi = gi_from_str(root, "foo/");
            assert!(gi.matched(root, true).is_ignore());
            assert!(gi.matched(root, false).is_none());
            assert!(gi.matched(format!("{root}/foo"), true).is_ignore());

            assert!(gi.matched_path_or_any_parents(root, true).is_none());

            let gi = gi_from_str(root, "/foo/");
            assert!(gi.matched(root, true).is_none());
            assert!(gi.matched(format!("{root}/foo"), true).is_ignore());
        }
    }

    ignored!(ig1, ROOT, "months", "months");
    ignored!(ig2, ROOT, "*.lock", "Cargo.lock");
    ignored!(ig3, ROOT, "*.rs", "src/main.rs");
    ignored!(ig4, ROOT, "src/*.rs", "src/main.rs");
    ignored!(ig5, ROOT, "/*.c", "cat-file.c");
    ignored!(ig6, ROOT, "/src/*.rs", "src/main.rs");
    ignored!(ig7, ROOT, "!src/main.rs\n*.rs", "src/main.rs");
    ignored!(ig8, ROOT, "foo/", "foo", true);
    ignored!(ig9, ROOT, "**/foo", "foo");
    ignored!(ig10, ROOT, "**/foo", "src/foo");
    ignored!(ig11, ROOT, "**/foo/**", "src/foo/bar");
    ignored!(ig12, ROOT, "**/foo/**", "wat/src/foo/bar/baz");
    ignored!(ig13, ROOT, "**/foo/bar", "foo/bar");
    ignored!(ig14, ROOT, "**/foo/bar", "src/foo/bar");
    ignored!(ig15, ROOT, "abc/**", "abc/x");
    ignored!(ig16, ROOT, "abc/**", "abc/x/y");
    ignored!(ig17, ROOT, "abc/**", "abc/x/y/z");
    ignored!(ig18, ROOT, "a/**/b", "a/b");
    ignored!(ig19, ROOT, "a/**/b", "a/x/b");
    ignored!(ig20, ROOT, "a/**/b", "a/x/y/b");
    ignored!(ig21, ROOT, r"\!xy", "!xy");
    ignored!(ig22, ROOT, r"\#foo", "#foo");
    ignored!(ig23, ROOT, "foo", "./foo");
    ignored!(ig24, ROOT, "target", "grep/target");
    ignored!(ig25, ROOT, "Cargo.lock", "./tabwriter-bin/Cargo.lock");
    ignored!(ig26, ROOT, "/foo/bar/baz", "./foo/bar/baz");
    ignored!(ig27, ROOT, "foo/", "xyz/foo", true);
    ignored!(ig28, "./src", "/llvm/", "./src/llvm", true);
    ignored!(ig29, ROOT, "node_modules/ ", "node_modules", true);
    ignored!(ig30, ROOT, "**/", "foo/bar", true);
    ignored!(ig31, ROOT, "path1/*", "path1/foo");
    ignored!(ig32, ROOT, ".a/b", ".a/b");
    ignored!(ig33, "./", ".a/b", ".a/b");
    ignored!(ig34, ".", ".a/b", ".a/b");
    ignored!(ig35, "./.", ".a/b", ".a/b");
    ignored!(ig36, "././", ".a/b", ".a/b");
    ignored!(ig37, "././.", ".a/b", ".a/b");
    ignored!(ig38, ROOT, "\\[", "[");
    ignored!(ig39, ROOT, "\\?", "?");
    ignored!(ig40, ROOT, "\\*", "*");
    ignored!(ig41, ROOT, "\\a", "a");
    ignored!(ig42, ROOT, "s*.rs", "sfoo.rs");
    ignored!(ig43, ROOT, "**", "foo.rs");
    ignored!(ig44, ROOT, "**/**/*", "a/foo.rs");

    not_ignored!(ignot1, ROOT, "amonths", "months");
    not_ignored!(ignot2, ROOT, "monthsa", "months");
    not_ignored!(ignot3, ROOT, "/src/*.rs", "src/grep/src/main.rs");
    not_ignored!(ignot4, ROOT, "/*.c", "mozilla-sha1/sha1.c");
    not_ignored!(ignot5, ROOT, "/src/*.rs", "src/grep/src/main.rs");
    not_ignored!(ignot6, ROOT, "*.rs\n!src/main.rs", "src/main.rs");
    not_ignored!(ignot7, ROOT, "foo/", "foo", false);
    not_ignored!(ignot8, ROOT, "**/foo/**", "wat/src/afoo/bar/baz");
    not_ignored!(ignot9, ROOT, "**/foo/**", "wat/src/fooa/bar/baz");
    not_ignored!(ignot10, ROOT, "**/foo/bar", "foo/src/bar");
    not_ignored!(ignot11, ROOT, "#foo", "#foo");
    not_ignored!(ignot12, ROOT, "\n\n\n", "foo");
    not_ignored!(ignot13, ROOT, "foo/**", "foo", true);
    not_ignored!(
        ignot14,
        "./third_party/protobuf",
        "m4/ltoptions.m4",
        "./third_party/protobuf/csharp/src/packages/repositories.config"
    );
    not_ignored!(ignot15, ROOT, "!/bar", "foo/bar");
    not_ignored!(ignot16, ROOT, "*\n!**/", "foo", true);
    not_ignored!(ignot17, ROOT, "src/*.rs", "src/grep/src/main.rs");
    not_ignored!(ignot18, ROOT, "path1/*", "path2/path1/foo");
    not_ignored!(ignot19, ROOT, "s*.rs", "src/foo.rs");

    ignored!(ig_bare_negation_after_ignore, ROOT, ".venv\n!", "a/.venv");
    ignored!(ig_bare_negation_cancels_ignore, ROOT, "*.tmp\n!", "a/x.tmp");
    ignored!(ig_ignore_after_bare_negation, ROOT, "!\n*.tmp", "a/x.tmp");
    not_ignored!(ig_bare_negation_only, ROOT, "!", "a/x.tmp");

    #[test]
    fn test_issue_2745() {
        let gi = GitignoreBuilder::new(ROOT)
            .add_str(None, r#"*[\<\>\:\"\/\\\|\?\*]*"#)
            .unwrap()
            .build()
            .unwrap();
        assert!(
            !gi.matched("folder/bar.txt", false).is_ignore(),
            "folder/bar.txt should not be ignored"
        );
        assert!(
            !gi.matched("foo.txt", false).is_ignore(),
            "foo.txt should not be ignored"
        );
    }

    fn bytes(s: &str) -> Vec<u8> {
        s.to_string().into_bytes()
    }

    fn path_string<P: AsRef<Path>>(path: P) -> String {
        path.as_ref().to_str().unwrap().to_string()
    }

    #[test]
    fn trailing_spaces_after_escaped_space() {
        let gi = gi_from_str(ROOT, "foo\\   ");
        assert!(gi.matched("foo ", false).is_ignore());
        assert!(!gi.matched("foo", false).is_ignore());
        assert!(!gi.matched("foo  ", false).is_ignore());
    }

    #[test]
    fn trailing_unescaped_spaces() {
        let gi = gi_from_str(ROOT, "foo  ");
        assert!(gi.matched("foo", false).is_ignore());
        assert!(!gi.matched("foo ", false).is_ignore());
    }

    #[test]
    fn trailing_escaped_space() {
        let gi = gi_from_str(ROOT, "foo\\ ");
        assert!(gi.matched("foo ", false).is_ignore());
        assert!(!gi.matched("foo", false).is_ignore());
    }

    #[test]
    fn parse_excludes_file1() {
        let data = bytes("[core]\nexcludesFile = /foo/bar");
        let got = super::parse_excludes_file(&data).unwrap();
        assert_eq!(path_string(got), "/foo/bar");
    }

    #[test]
    fn parse_excludes_file2() {
        let data = bytes("[core]\nexcludesFile = ~/foo/bar");
        let got = super::parse_excludes_file(&data).unwrap();
        assert_eq!(path_string(got), super::expand_tilde("~/foo/bar"));
    }

    #[test]
    fn parse_excludes_file3() {
        let data = bytes("[core]\nexcludeFile = /foo/bar");
        assert!(super::parse_excludes_file(&data).is_none());
    }

    #[test]
    fn parse_excludes_file4() {
        let data = bytes("[core]\nexcludesFile = \"~/foo/bar\"");
        let got = super::parse_excludes_file(&data);
        assert_eq!(
            path_string(got.unwrap()),
            super::expand_tilde("~/foo/bar")
        );
    }

    #[test]
    fn parse_excludes_file5() {
        let data = bytes("[core]\nexcludesFile = \" \"~/foo/bar \" \"");
        let got = super::parse_excludes_file(&data).unwrap();
        assert_eq!(path_string(got), " ~/foo/bar  ");

        let bad = bytes("[core]\nexcludesFile = \"~/foo/bar");
        assert!(super::parse_excludes_file(&bad).is_none());
    }

    #[test]
    fn parse_excludes_file6() {
        let data = bytes("[core]\nexcludesFile = C:/Users/RUNNER~1/foo/bar");
        let got = super::parse_excludes_file(&data).unwrap();
        assert_eq!(path_string(got), "C:/Users/RUNNER~1/foo/bar");
    }

    #[test]
    fn expand_tilde_leading() {
        let Some(home) = super::home_dir() else { return };
        let home = home.to_str().unwrap();
        assert_eq!(super::expand_tilde("~"), home);
        assert_eq!(
            super::expand_tilde("~/foo/bar"),
            format!("{home}/foo/bar")
        );
        #[cfg(windows)]
        assert_eq!(super::expand_tilde(r"~\foo"), format!(r"{home}\foo"));
        #[cfg(not(windows))]
        assert_eq!(super::expand_tilde(r"~\foo"), r"~\foo");
    }

    #[test]
    fn expand_tilde_not_leading() {
        for path in [
            "/foo/bar",
            "/foo~/bar",
            "/foo/~/bar",
            "C:/PROGRA~1/foo",
            "C:/Users/RUNNER~1/AppData/Local/Temp/foo",
        ] {
            assert_eq!(super::expand_tilde(path), path);
        }
    }

    #[test]
    fn regression_106() {
        gi_from_str("/", " ");
    }

    #[test]
    fn case_insensitive() {
        let gi = GitignoreBuilder::new(ROOT)
            .case_insensitive(true)
            .unwrap()
            .add_str(None, "*.html")
            .unwrap()
            .build()
            .unwrap();
        assert!(gi.matched("foo.html", false).is_ignore());
        assert!(gi.matched("foo.HTML", false).is_ignore());
        assert!(!gi.matched("foo.htm", false).is_ignore());
        assert!(!gi.matched("foo.HTM", false).is_ignore());
    }

    // `\/` is an escaped slash, but `\\/` is an escaped backslash and a slash.
    ignored!(ig_escaped_slash, ROOT, r"foo\/", "foo", true);
    #[cfg(unix)]
    ignored!(ig_escaped_backslash_dir, ROOT, r"foo\\/", r"foo\", true);
    #[cfg(unix)]
    not_ignored!(ig_escaped_backslash_file, ROOT, r"foo\\/", r"foo\");

    ignored!(cs1, ROOT, "*.html", "foo.html");
    not_ignored!(cs2, ROOT, "*.html", "foo.HTML");
    not_ignored!(cs3, ROOT, "*.html", "foo.htm");
    not_ignored!(cs4, ROOT, "*.html", "foo.HTM");

    #[test]
    fn empty_builder_preserves_root() {
        let gi = GitignoreBuilder::new(ROOT).build().unwrap();
        assert_eq!(gi.path(), Path::new(ROOT));
        assert!(gi.is_empty());
        assert_eq!(0, gi.len());
        assert_eq!(0, gi.num_ignores());
        assert_eq!(0, gi.num_whitelists());
        assert!(!gi.matched("anything", false).is_ignore());
    }

    #[test]
    fn wildmatch_utf8_classes_and_windows_devices() {
        assert!(super::git_wildmatch("a?c", "aéc", false));
        assert!(!super::git_wildmatch("a?c", "a/c", false));
        assert!(super::git_wildmatch("a[[:digit:]]b", "a7b", false));
        assert!(super::git_wildmatch("a[[:lower:]]b", "aZb", true));
        assert!(!super::git_wildmatch("a[[:bad:]]b", "axb", false));
        assert!(super::is_windows_device_or_pipe_path(Path::new(r"\\.\NUL")));
        assert!(super::is_windows_device_or_pipe_path(Path::new(
            "dir/com1.txt"
        )));
        assert!(super::is_windows_device_or_pipe_path(Path::new(
            "conout$:ads"
        )));
        assert!(!super::is_windows_device_or_pipe_path(Path::new(
            "dir/com0.txt"
        )));
        assert!(!super::is_windows_device_or_pipe_path(Path::new(
            "dir/config"
        )));
        assert_eq!(
            super::strip_windows_verbatim_slash(
                "//?/C:/Users/me/work/repo/.git"
            ),
            "C:/Users/me/work/repo/.git"
        );
        assert_eq!(
            super::strip_windows_verbatim_slash("//?/UNC/srv/share/repo/.git"),
            "//srv/share/repo/.git"
        );
    }
}
