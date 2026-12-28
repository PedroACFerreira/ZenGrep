use std::env;
use std::error;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use bstr::ByteSlice;

static TEST_DIR: &str = "ripgrep-tests";
static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

/// Setup an empty work directory and return a command pointing to the ripgrep
/// executable whose CWD is set to the work directory.
pub fn setup(test_name: &str) -> (Dir, TestCommand) {
    let dir = Dir::new(test_name);
    let cmd = dir.command();
    (dir, cmd)
}

/// Like `setup`, but uses PCRE2 as the underlying regex engine.
pub fn setup_pcre2(test_name: &str) -> (Dir, TestCommand) {
    let mut dir = Dir::new(test_name);
    dir.pcre2(true);
    let cmd = dir.command();
    (dir, cmd)
}

/// Break the given string into lines, sort them and then join them back together.
pub fn sort_lines(lines: &str) -> String {
    let mut lines: Vec<&str> = lines.trim().lines().collect();
    lines.sort();
    format!("{}\n", lines.join("\n"))
}

/// Returns true if and only if the given program can be executed with `--help`.
pub fn cmd_exists(program: &str) -> bool {
    Command::new(program)
        .arg("--help")
        .output()
        .is_ok_and(|o| o.status.success())
}

#[derive(Debug)]
struct DirCleanup {
    test_root: PathBuf,
    outer: PathBuf,
    cache: PathBuf,
    telemetry: PathBuf,
    zrg_exe: PathBuf,
}

#[cfg(unix)]
fn make_tree_writable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(md) = fs::symlink_metadata(path)
        && md.is_dir()
    {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
        if let Ok(rd) = fs::read_dir(path) {
            for ent in rd.flatten() {
                make_tree_writable(&ent.path());
            }
        }
    }
}

fn drain_test_cache_children(cdir: &Path, zrg_exe: &Path) {
    let Ok(rd) = fs::read_dir(cdir) else { return };
    let mut has_wsock = false;
    let mut lock_paths = Vec::new();
    for ent in rd.flatten() {
        let p = ent.path();
        match p.extension().and_then(OsStr::to_str) {
            Some("wsock") => has_wsock = true,
            Some("lock" | "wlock") => lock_paths.push(p),
            _ => {}
        }
    }
    if has_wsock && zrg_exe.is_file() {
        let _ = cmd_for_bin(zrg_exe)
            .args(["--zrg-watch-internal", "--stop-all"])
            .env("ZRG_CACHE_DIR", cdir)
            .env("ZRG_TELEMETRY", "0")
            .stdin(process::Stdio::null())
            .stdout(process::Stdio::null())
            .stderr(process::Stdio::null())
            .status();
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        for lp in lock_paths {
            if let Ok(f) =
                fs::OpenOptions::new().read(true).write(true).open(&lp)
            {
                unsafe {
                    let _ = libc::flock(f.as_raw_fd(), libc::LOCK_EX);
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = lock_paths;
}

impl Drop for DirCleanup {
    fn drop(&mut self) {
        if env::var_os("ZRG_KEEP_TEST_DIRS")
            .is_some_and(|v| !v.is_empty() && v != "0")
        {
            return;
        }
        for cdir in [&self.cache, &self.outer.join("work/cache")] {
            if cdir.is_dir() {
                drain_test_cache_children(cdir, &self.zrg_exe);
            }
        }
        if fs::remove_dir_all(&self.outer).is_err() {
            #[cfg(unix)]
            make_tree_writable(&self.outer);
            let _ = fs::remove_dir_all(&self.outer);
        }
        if let Some(parent) = self.outer.parent() {
            let _ = fs::remove_dir(parent);
        }
        let _ = fs::remove_dir(&self.test_root);
    }
}

/// Dir represents a directory in which tests should be run.
#[derive(Clone, Debug)]
pub struct Dir {
    root: PathBuf,
    dir: PathBuf,
    cleanup: Arc<DirCleanup>,
    pcre2: bool,
}

impl Dir {
    /// Create a new test working directory with the given name.
    pub fn new(name: &str) -> Dir {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let root = env::current_exe()
            .unwrap()
            .parent()
            .expect("executable's directory")
            .to_path_buf();
        let non_tmp = |k: &str| {
            env::var_os(k)
                .filter(|p| !p.is_empty() && !Path::new(p).starts_with("/tmp"))
        };
        let base_tmp = if let Some(p) = non_tmp("TMPDIR") {
            PathBuf::from(p)
        } else if let Some(xdg) = non_tmp("XDG_CACHE_HOME") {
            PathBuf::from(xdg).join("zrg-test-scratch")
        } else if cfg!(unix) && Path::new("/var/tmp").is_dir() {
            PathBuf::from("/var/tmp")
        } else {
            env::temp_dir()
        };
        let test_root = base_tmp.join(TEST_DIR);
        let outer =
            test_root.join(name).join(format!("{}-{id}", process::id()));
        if outer.exists() {
            nice_err(&outer, fs::remove_dir_all(&outer));
        }
        let dir = outer.join("work");
        let cache = outer.join("cache");
        let telemetry = outer.join("telemetry");
        nice_err(&dir, repeat(|| fs::create_dir_all(&dir)));
        let zrg_exe = env::var_os("CARGO_BIN_EXE_zrg")
            .or_else(|| env::var_os("CARGO_BIN_EXE_rg"))
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                root.join(format!("../zrg{}", env::consts::EXE_SUFFIX))
            });
        let cleanup = Arc::new(DirCleanup {
            test_root,
            outer,
            cache,
            telemetry,
            zrg_exe,
        });
        Dir { root, dir, cleanup, pcre2: false }
    }

    pub fn pcre2(&mut self, yes: bool) {
        self.pcre2 = yes;
    }

    pub fn is_pcre2(&self) -> bool {
        self.pcre2
    }

    pub fn create<P: AsRef<Path>>(&self, name: P, contents: &str) {
        self.create_bytes(name, contents.as_bytes());
    }

    #[allow(dead_code)]
    pub fn try_create<P: AsRef<Path>>(
        &self,
        name: P,
        contents: &str,
    ) -> io::Result<()> {
        self.try_create_bytes(self.dir.join(name), contents.as_bytes())
    }

    pub fn create_size<P: AsRef<Path>>(&self, name: P, filesize: u64) {
        let path = self.dir.join(name);
        let file = nice_err(&path, File::create(&path));
        nice_err(&path, file.set_len(filesize));
    }

    pub fn create_bytes<P: AsRef<Path>>(&self, name: P, contents: &[u8]) {
        let path = self.dir.join(&name);
        nice_err(&path, self.try_create_bytes(name, contents));
    }

    pub fn try_create_bytes<P: AsRef<Path>>(
        &self,
        name: P,
        contents: &[u8],
    ) -> io::Result<()> {
        let mut file = File::create(self.dir.join(name))?;
        file.write_all(contents)?;
        file.flush()
    }

    pub fn create_dir<P: AsRef<Path>>(&self, path: P) {
        let path = self.dir.join(path);
        nice_err(&path, repeat(|| fs::create_dir_all(&path)));
    }

    /// Creates a new command set to use the ZenGrep executable in this working directory.
    pub fn command(&self) -> TestCommand {
        let mut cmd = self.bin();
        cmd.env_remove("RIPGREP_CONFIG_PATH");
        cmd.env("ZRG_WATCH_IDLE_SECS", "2");
        cmd.env("ZRG_CACHE_DIR", &self.cleanup.cache);
        cmd.env("ZRG_TELEMETRY_DIR", &self.cleanup.telemetry);
        cmd.current_dir(&self.dir);
        cmd.arg("--path-separator").arg("/");
        if self.is_pcre2() {
            cmd.arg("--pcre2");
        }
        TestCommand { dir: self.clone(), cmd }
    }

    pub fn bin(&self) -> process::Command {
        let rg = env::var_os("CARGO_BIN_EXE_zrg")
            .or_else(|| env::var_os("CARGO_BIN_EXE_rg"))
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                self.root.join(format!("../zrg{}", env::consts::EXE_SUFFIX))
            });
        cmd_for_bin(&rg)
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    #[cfg(not(windows))]
    pub fn link_dir<S: AsRef<Path>, T: AsRef<Path>>(&self, src: S, target: T) {
        use std::os::unix::fs::symlink;
        let (src, target) = (self.dir.join(src), self.dir.join(target));
        let _ = fs::remove_file(&target);
        nice_err(&target, symlink(&src, &target));
    }

    #[cfg(windows)]
    pub fn link_dir<S: AsRef<Path>, T: AsRef<Path>>(&self, src: S, target: T) {
        use std::os::windows::fs::symlink_dir;
        let (src, target) = (self.dir.join(src), self.dir.join(target));
        let _ = fs::remove_dir(&target);
        nice_err(&target, symlink_dir(&src, &target));
    }

    #[cfg(not(windows))]
    pub fn link_file<S: AsRef<Path>, T: AsRef<Path>>(
        &self,
        src: S,
        target: T,
    ) {
        self.link_dir(src, target);
    }

    #[cfg(windows)]
    #[allow(dead_code)]
    pub fn link_file<S: AsRef<Path>, T: AsRef<Path>>(
        &self,
        src: S,
        target: T,
    ) {
        use std::os::windows::fs::symlink_file;
        let (src, target) = (self.dir.join(src), self.dir.join(target));
        let _ = fs::remove_file(&target);
        nice_err(&target, symlink_file(&src, &target));
    }
}

/// A simple wrapper around a process::Command with some conveniences.
#[derive(Debug)]
pub struct TestCommand {
    dir: Dir,
    cmd: Command,
}

impl TestCommand {
    pub fn cmd(&mut self) -> &mut Command {
        &mut self.cmd
    }

    pub fn arg<A: AsRef<OsStr>>(&mut self, arg: A) -> &mut TestCommand {
        self.cmd.arg(arg);
        self
    }

    pub fn args<I, A>(&mut self, args: I) -> &mut TestCommand
    where
        I: IntoIterator<Item = A>,
        A: AsRef<OsStr>,
    {
        self.cmd.args(args);
        self
    }

    #[allow(dead_code)]
    pub fn env(
        &mut self,
        key: impl AsRef<OsStr>,
        val: impl AsRef<OsStr>,
    ) -> &mut TestCommand {
        self.cmd.env(key, val);
        self
    }

    pub fn current_dir<P: AsRef<Path>>(&mut self, dir: P) -> &mut TestCommand {
        self.cmd.current_dir(self.dir.path().join(dir));
        self
    }

    pub fn stdout(&mut self) -> String {
        let o = self.output();
        String::from_utf8_lossy(&o.stdout).into_owned()
    }

    /// Pipe `input` to a command, and collect the output.
    pub fn pipe(&mut self, input: &[u8]) -> String {
        self.cmd.stdin(process::Stdio::piped());
        self.cmd.stdout(process::Stdio::piped());
        self.cmd.stderr(process::Stdio::piped());

        let mut child = self.cmd.spawn().unwrap();
        let mut stdin = child.stdin.take().expect("expected standard input");
        let input = input.to_owned();
        let worker = thread::spawn(move || stdin.write_all(&input));

        let mut raw = child.wait_with_output().unwrap();
        raw.stderr = strip_jemalloc_nonsense(&raw.stderr);
        let output = self.expect_success(raw);
        worker.join().unwrap().unwrap();

        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    pub fn output(&mut self) -> process::Output {
        let output = self.raw_output();
        self.expect_success(output)
    }

    pub fn raw_output(&mut self) -> process::Output {
        let mut output = self.cmd.output().unwrap();
        output.stderr = strip_jemalloc_nonsense(&output.stderr);
        output
    }

    #[track_caller]
    fn fail(&self, msg: &str, o: &process::Output) -> ! {
        panic!(
            "\n\n===== {:?} =====\n{msg}\n\ncwd: {}\n\ndir list: {:?}\n\nstatus: {}\n\nstdout: {}\n\nstderr: {}\n\n=====\n",
            self.cmd,
            self.dir.dir.display(),
            dir_list(&self.dir.dir),
            o.status,
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr),
        );
    }

    #[track_caller]
    pub fn assert_err(&mut self) {
        let o = self.raw_output();
        if o.status.success() {
            self.fail("command succeeded but expected failure!", &o);
        }
    }

    #[track_caller]
    pub fn assert_exit_code(&mut self, expected_code: i32) {
        let o = self.raw_output();
        if o.status.code() != Some(expected_code) {
            self.fail(
                &format!(
                    "expected exit code {expected_code}, got {:?}",
                    o.status.code()
                ),
                &o,
            );
        }
    }

    #[track_caller]
    pub fn assert_non_empty_stderr(&mut self) {
        let o = self.raw_output();
        if o.status.success() || o.stderr.is_empty() {
            self.fail("command succeeded or had empty stderr!", &o);
        }
    }

    #[track_caller]
    fn expect_success(&self, o: process::Output) -> process::Output {
        if !o.status.success() {
            let hint = if o.stderr.is_empty() {
                "\n\nDid your search end up with no results?"
            } else {
                ""
            };
            self.fail(
                &format!("command failed but expected success!{hint}"),
                &o,
            );
        }
        o
    }
}

fn nice_err<T, E: error::Error>(path: &Path, res: Result<T, E>) -> T {
    res.unwrap_or_else(|err| panic!("{}: {err:?}", path.display()))
}

fn repeat<F: FnMut() -> io::Result<()>>(mut f: F) -> io::Result<()> {
    let mut last_err = None;
    for _ in 0..10 {
        match f() {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                thread::sleep(Duration::from_millis(500));
            }
        }
    }
    Err(last_err.unwrap())
}

fn dir_list<P: AsRef<Path>>(dir: P) -> Vec<String> {
    walkdir::WalkDir::new(dir)
        .follow_links(true)
        .into_iter()
        .map(|result| result.unwrap().path().to_string_lossy().into_owned())
        .collect()
}

fn cmd_for_bin(bin: &Path) -> Command {
    match cross_runner() {
        None => Command::new(bin),
        Some(runner) => {
            let mut cmd = Command::new(runner);
            cmd.arg(bin);
            cmd
        }
    }
}

/// Returns the path to the ZenGrep binary under test.
#[allow(dead_code)]
pub fn zrg_bin(dir: &Dir) -> PathBuf {
    PathBuf::from(dir.command().cmd().get_program())
}

/// Ensures `zrg-grep-shim` is built and up-to-date alongside `zrg`, returning its path.
#[allow(dead_code)]
pub fn ensure_shim(zrg: &Path) -> PathBuf {
    static SHIM: OnceLock<PathBuf> = OnceLock::new();
    SHIM.get_or_init(|| {
        if let Some(p) = env::var_os("CARGO_BIN_EXE_zrg-grep-shim")
            .map(PathBuf::from)
            .filter(|p| p.is_file())
        {
            return p;
        }
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let cand = zrg
            .parent()
            .unwrap()
            .join(format!("zrg-grep-shim{}", env::consts::EXE_SUFFIX));
        let bin_mtime = fs::metadata(&cand).and_then(|m| m.modified()).ok();
        let stale = bin_mtime.is_none_or(|bm| {
            [
                "crates/grep-shim/src/main.rs",
                "crates/grep-shim/Cargo.toml",
                "crates/core/proc_shared.rs",
            ]
            .into_iter()
            .filter_map(|rel| {
                fs::metadata(manifest_dir.join(rel))
                    .and_then(|m| m.modified())
                    .ok()
            })
            .any(|sm| sm > bm)
        });
        if stale {
            let status = Command::new("cargo")
                .current_dir(manifest_dir)
                .args(["build", "-q", "-p", "zrg-grep-shim"])
                .status()
                .unwrap();
            assert!(status.success(), "could not build zrg-grep-shim");
            assert!(cand.is_file(), "missing {}", cand.display());
        }
        cand
    })
    .clone()
}

/// Creates a minimal `.git` stub (`HEAD` + `info/`) without spawning `git`.
#[allow(dead_code)]
pub fn init_git_stub(repo: &Path) {
    fs::create_dir_all(repo.join(".git/info")).unwrap();
    fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
}

/// Writes multiple `(relative_path, utf8_body)` files under `base`.
#[allow(dead_code)]
pub fn write_tree(base: &Path, files: &[(&str, &str)]) {
    for (rel, body) in files {
        let path = base.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, body).unwrap();
    }
}

/// A scratch dir plus `zrg` isolated from host Git/ripgrep config and telemetry.
#[derive(Clone)]
pub struct TestEnv {
    pub dir: Dir,
    pub zrg: PathBuf,
    pub home: PathBuf,
    pub cache: PathBuf,
}

impl TestEnv {
    pub fn new(name: &str) -> Self {
        let dir = Dir::new(name);
        let zrg = zrg_bin(&dir);
        let (home, cache) =
            (dir.path().join("home"), dir.path().join("cache"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&cache).unwrap();
        Self { dir, zrg, home, cache }
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    pub fn cmd_in(&self, cwd: &Path) -> Command {
        let mut cmd = cmd_for_bin(&self.zrg);
        cmd.current_dir(cwd)
            .env("HOME", &self.home)
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("GIT_CONFIG_GLOBAL")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("RIPGREP_CONFIG_PATH")
            .env("ZRG_CACHE_DIR", &self.cache)
            .env("ZRG_TELEMETRY", "0")
            .env("ZRG_WATCH_IDLE_SECS", "2");
        cmd
    }

    pub fn run_in(&self, cwd: &Path, args: &[&str]) -> process::Output {
        self.cmd_in(cwd).args(args).output().unwrap()
    }

    /// Asserts `--index` and `--no-index` agree on exit code and stdout, and
    /// returns that stdout.
    pub fn index_parity_in(&self, cwd: &Path, args: &[&str]) -> String {
        let run = |mode: &str| {
            self.run_in(
                cwd,
                &[&[mode, "--path-separator", "/"], args].concat(),
            )
        };
        let (idx, cold) = (run("--index"), run("--no-index"));
        assert_eq!(
            (idx.status.code(), &idx.stdout),
            (cold.status.code(), &cold.stdout),
            "parity mismatch for {args:?}\nidx stderr: {}\ncold stderr: {}",
            String::from_utf8_lossy(&idx.stderr),
            String::from_utf8_lossy(&cold.stderr),
        );
        String::from_utf8_lossy(&idx.stdout).into_owned()
    }
}

fn cross_runner() -> Option<String> {
    let runner = env::var("CROSS_RUNNER")
        .ok()
        .filter(|r| !r.is_empty() && r != "empty")?;
    let _ = runner;
    if cfg!(target_arch = "powerpc64") {
        Some("qemu-ppc64".to_string())
    } else if cfg!(target_arch = "x86") {
        Some("i386".to_string())
    } else {
        Some(format!("qemu-{}", env::consts::ARCH))
    }
}

pub fn is_cross() -> bool {
    env::var("CROSS_RUNNER").is_ok_and(|v| !v.is_empty())
}

fn strip_jemalloc_nonsense(data: &[u8]) -> Vec<u8> {
    bstr::concat(
        data.lines_with_terminator()
            .filter(|line| !line.starts_with_str("<jemalloc>:")),
    )
}
