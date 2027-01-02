//! Condensed GNU grep shim integration tests.
//!
//! POSIX/GNU BRE, ERE, and fixed-string parity, linear `-o -w`, safe delegation
//! fallbacks, recursion guards, merged stream ordering, and `/dev/full` write errors.
#![cfg(unix)]

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use crate::util::{Dir, ensure_shim, sort_lines, write_tree, zrg_bin};

fn system_grep() -> Option<PathBuf> {
    ["/usr/bin/grep", "/bin/grep"]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
}

fn system_grep_is_gnu() -> bool {
    system_grep()
        .and_then(|grep| Command::new(grep).arg("--version").output().ok())
        .is_some_and(|out| {
            String::from_utf8_lossy(&out.stdout).contains("GNU grep")
                || String::from_utf8_lossy(&out.stderr).contains("GNU grep")
        })
}

fn wait_with_deadline(
    child: &mut Child,
    limit: Duration,
) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {}
            Err(_) => return None,
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

struct ShimLayout {
    grep: PathBuf,
    egrep: PathBuf,
    fgrep: PathBuf,
    path: String,
    sys: PathBuf,
}

fn layout(dir: &Dir) -> Option<ShimLayout> {
    let sys = system_grep()?;
    let (zrg, bin) = (zrg_bin(dir), dir.path().join("bin"));
    let shim = ensure_shim(&zrg);
    fs::create_dir_all(&bin).unwrap();
    for (src, name) in
        [(&shim, "grep"), (&shim, "egrep"), (&shim, "fgrep"), (&zrg, "zrg")]
    {
        symlink(src, bin.join(name)).unwrap();
    }
    let path =
        format!("{}:{}", bin.display(), sys.parent().unwrap().display());
    Some(ShimLayout {
        grep: bin.join("grep"),
        egrep: bin.join("egrep"),
        fgrep: bin.join("fgrep"),
        path,
        sys,
    })
}

fn run_prog_lc(
    prog: &Path,
    cwd: Option<&Path>,
    path: &str,
    lc: &str,
    force_zrg: bool,
    args: &[&str],
) -> Output {
    let mut cmd = Command::new(prog);
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    if force_zrg {
        cmd.env("ZRG_FORCE_SHIM_ZRG", "1");
    }
    cmd.env("PATH", path)
        .env("LC_ALL", lc)
        .env("ZRG_TELEMETRY", "0")
        .env_remove("POSIXLY_CORRECT")
        .args(args)
        .output()
        .unwrap()
}

fn assert_same(got: &Output, exp: &Output, sorted: bool, ctx: &str) {
    let out = |o: &Output| {
        if sorted {
            sort_lines(&String::from_utf8_lossy(&o.stdout)).into_bytes()
        } else {
            o.stdout.clone()
        }
    };
    assert_eq!(
        (got.status.code(), out(got)),
        (exp.status.code(), out(exp)),
        "{ctx}"
    );
}

#[cfg(feature = "pcre2")]
fn run_piped(prog: &Path, path: &str, args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(prog)
        .env("PATH", path)
        .env("LC_ALL", "C.UTF-8")
        .env_remove("ZRG_SHIM_DEPTH")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(e) = child.stdin.take().unwrap().write_all(input)
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        panic!("stdin write failed: {e}");
    }
    child.wait_with_output().unwrap()
}

/// `grep`, `egrep`, and `fgrep` match GNU grep across flags/brackets/`--exclude-dir` and stay linear on `-o -w`.
#[test]
fn gnu_grep_egrep_fgrep_parity_exclude_dir_and_linear_ow() {
    let dir = Dir::new("shim_parity");
    let Some(lay) = layout(&dir) else { return };

    // Linear-time `-o -w` check on giant ASCII & UTF-8 lines (runs on both GNU and BSD hosts).
    let mut js = String::with_capacity(600_000);
    for i in 0..25_000 {
        let _ = write!(&mut js, "data{i}=data+{i};");
    }
    js.push('\n');
    let mut cafe = "café ".repeat(12_000);
    cafe.push('\n');
    for (fname, body, pat, hits) in [
        ("bundle.min.js", js, "data", 25_000usize),
        ("cafe.txt", cafe, "café", 12_000usize),
    ] {
        let p = dir.path().join(fname);
        fs::write(&p, body).unwrap();
        let t0 = Instant::now();
        let out = run_prog_lc(
            &lay.grep,
            None,
            &lay.path,
            "C.UTF-8",
            true,
            &["-o", "-w", pat, p.to_str().unwrap()],
        );
        assert_eq!(
            (
                out.status.code(),
                out.stdout.iter().filter(|&&b| b == b'\n').count()
            ),
            (Some(0), hits)
        );
        assert!(
            t0.elapsed().as_secs_f64() < 2.0,
            "{fname} took {:?}",
            t0.elapsed()
        );
    }

    if !system_grep_is_gnu() {
        return;
    }

    let corpus = dir.path().join("corpus");
    write_tree(
        &corpus,
        &[
            ("a.txt", "Foo\nfoo bar\nfoobar\nexact\nfoo\na.b\naxb\n[]\n"),
            ("b.txt", "keep\nbefore\nhit\nafter\ntail\n"),
            ("brackets.txt", "]\n]a\na]\nb\n[]\nxa\n"),
            ("words.txt", "foo\nfoobar\n foo \n(foo)\nbar foo\nFOO\n"),
            ("blank.txt", "\nalpha\n\n"),
            ("nonewline.txt", "tail-token"),
            ("skip.log", "keep\n"),
            ("sub/c.txt", "keep me\n"),
            (".hidden", "keep hidden\n"),
        ],
    );
    fs::write(corpus.join("bin.dat"), b"hello\0world\nkeep\n").unwrap();

    let root = corpus.to_str().unwrap();
    let p = |n: &str| corpus.join(n).to_str().unwrap().to_owned();
    let (a, b, br, words, blank, nonew, bin) = (
        p("a.txt"),
        p("b.txt"),
        p("brackets.txt"),
        p("words.txt"),
        p("blank.txt"),
        p("nonewline.txt"),
        p("bin.dat"),
    );

    for (kind, args, sort, force) in [
        ("grep", &["-n", "foo", &a][..], false, true),
        ("grep", &["-n", "-H", "foo", &a], false, true),
        ("grep", &["-n", "-h", "foo", &a, &words], false, true),
        ("grep", &["-r", "-n", "keep", root], true, true),
        ("grep", &["-r", "-l", "keep", root], true, true),
        ("grep", &["-r", "-L", "keep", root], true, true),
        ("grep", &["-r", "-c", "keep", root], true, true),
        ("grep", &["-o", "foo", &a], false, true),
        ("grep", &["-w", "-i", "-n", "foo", &words], false, true),
        ("grep", &["-x", "-n", "exact", &a], false, true),
        ("grep", &["-v", "-n", "foo", &words], false, true),
        ("grep", &["-A", "1", "-B", "1", "hit", &b], false, true),
        ("grep", &["-m", "2", "foo", &a], false, true),
        ("grep", &["-n", "-e", "foo", "-e", "exact", &a], false, true),
        ("grep", &["-n", "[]a]", &br], false, true),
        ("grep", &["-n", "[^]a]", &br], false, true),
        ("grep", &["-n", r"\<foo\>", &words], false, true),
        ("grep", &["-n", "^$", &blank], false, true),
        ("grep", &["-n", "tail-token", &nonew], false, true),
        (
            "grep",
            &[
                "-r",
                "--include",
                "*.txt",
                "--exclude",
                "*.log",
                "--exclude-dir",
                "sub",
                "keep",
                root,
            ],
            true,
            true,
        ),
        ("grep", &["-a", "keep", &bin], false, true),
        ("grep", &["-I", "keep", &bin], false, false),
        ("egrep", &["foo|exact", &a], false, true),
        ("egrep", &[r"\bfoo\b", &words], false, true),
        ("fgrep", &["a.b", &a], false, true),
        ("fgrep", &["[]", &a], false, true),
    ] {
        let (prog, pfx): (&Path, &[&str]) = match kind {
            "egrep" => (&lay.egrep, &["-E"]),
            "fgrep" => (&lay.fgrep, &["-F"]),
            _ => (&lay.grep, &[]),
        };
        let mut ref_args = pfx.to_vec();
        ref_args.extend_from_slice(args);
        assert_same(
            &run_prog_lc(prog, None, &lay.path, "C.UTF-8", force, args),
            &run_prog_lc(
                &lay.sys, None, &lay.path, "C.UTF-8", false, &ref_args,
            ),
            sort,
            &format!("{kind} {args:?}"),
        );
    }

    for prog in [&lay.egrep, &lay.fgrep] {
        let ver = run_prog_lc(
            prog,
            None,
            &lay.path,
            "C.UTF-8",
            false,
            &["--version"],
        );
        assert!(
            ver.status.success()
                && !String::from_utf8_lossy(&ver.stderr)
                    .to_lowercase()
                    .contains("obsolescent")
        );
    }

    let excl_root = dir.path().join("excl_probe");
    write_tree(&excl_root, &[("build/sub/hit.txt", "needle_here\n")]);
    let (sub_dir, build_dir) =
        (excl_root.join("build/sub"), excl_root.join("build"));
    for args in [
        &[
            "-rn",
            "--exclude-dir=build",
            "needle_here",
            sub_dir.to_str().unwrap(),
        ][..],
        &[
            "-rn",
            "--exclude-dir=build",
            "needle_here",
            build_dir.to_str().unwrap(),
        ],
        &["-rn", "--exclude-dir=.", "needle_here", sub_dir.to_str().unwrap()],
    ] {
        assert_same(
            &run_prog_lc(&lay.grep, None, &lay.path, "C.UTF-8", false, args),
            &run_prog_lc(&lay.sys, None, &lay.path, "C.UTF-8", false, args),
            false,
            &format!("{args:?}"),
        );
    }
}

/// Stdin pipes, backrefs, leftmost-longest `-o`, locales, PCRE2 `NOTBOL`, and recursion guards stay safe.
#[test]
fn shim_fallbacks_pcre2_notbol_and_loop_guards() {
    let dir = Dir::new("shim_fallbacks_loops");
    let Some(lay) = layout(&dir) else { return };

    // Two shim copies on `PATH` never recurse into each other.
    let marker = b"ZRG_GREP_SHIM_BINARY_MARKER_V01";
    let shim = ensure_shim(&zrg_bin(&dir));
    assert!(
        fs::read(&shim).unwrap().windows(marker.len()).any(|w| w == marker)
    );
    let (bin1, bin2) = (dir.path().join("bin1"), dir.path().join("bin2"));
    fs::create_dir_all(&bin1).unwrap();
    fs::create_dir_all(&bin2).unwrap();
    for dst in [bin1.join("grep"), bin2.join("grep")] {
        fs::copy(&shim, &dst).unwrap();
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert_ne!(
        (
            fs::metadata(bin1.join("grep")).unwrap().dev(),
            fs::metadata(bin1.join("grep")).unwrap().ino()
        ),
        (
            fs::metadata(bin2.join("grep")).unwrap().dev(),
            fs::metadata(bin2.join("grep")).unwrap().ino()
        )
    );
    let dual_path = format!(
        "{}:{}:{}",
        bin1.display(),
        bin2.display(),
        lay.sys.parent().unwrap().display()
    );
    let mut child = loop {
        match Command::new(bin1.join("grep"))
            .env("PATH", &dual_path)
            .env("LC_ALL", "C.UTF-8")
            .env("ZRG_TELEMETRY", "0")
            .env_remove("ZRG_SHIM_DEPTH")
            .args([r"\(ab\)\1"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => break c,
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("spawn bin1/grep failed: {e}"),
        }
    };
    child.stdin.take().unwrap().write_all(b"nope\nabab\n").unwrap();
    let st = wait_with_deadline(&mut child, Duration::from_secs(10));
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        (st.and_then(|s| s.code()), &out.stdout[..]),
        (Some(0), &b"abab\n"[..])
    );

    if !system_grep_is_gnu() {
        return;
    }

    write_tree(
        dir.path(),
        &[("back.txt", "abab\nnope\n"), ("alt.txt", "ab\n")],
    );
    for args in [
        &[r"\(ab\)\1", "back.txt"][..],
        &["-o", "-E", "a|ab", "alt.txt"],
        &["-o", "-E", "ab|a", "alt.txt"],
    ] {
        assert_same(
            &run_prog_lc(
                &lay.grep,
                Some(dir.path()),
                &lay.path,
                "C",
                false,
                args,
            ),
            &run_prog_lc(
                &lay.sys,
                Some(dir.path()),
                &lay.path,
                "C",
                false,
                args,
            ),
            false,
            &format!("{args:?}"),
        );
    }

    if Command::new("locale").arg("-a").output().is_ok_and(|o| {
        String::from_utf8_lossy(&o.stdout).lines().any(|l| {
            l.eq_ignore_ascii_case("tr_TR.utf8")
                || l.eq_ignore_ascii_case("tr_TR.UTF-8")
        })
    }) {
        let alt = dir.path().join("alt.txt");
        for pat in ["i", "I"] {
            assert_same(
                &run_prog_lc(
                    &lay.grep,
                    None,
                    &lay.path,
                    "tr_TR.UTF-8",
                    false,
                    &["-i", pat, alt.to_str().unwrap()],
                ),
                &run_prog_lc(
                    &lay.sys,
                    None,
                    &lay.path,
                    "tr_TR.UTF-8",
                    false,
                    &["-i", pat, alt.to_str().unwrap()],
                ),
                false,
                pat,
            );
        }
    }

    #[cfg(feature = "pcre2")]
    for (args, stdin) in [
        (&["-P", "-a", r"\Afoo"][..], &b"\x80foo\n"[..]),
        (&["-P", "-a", r"^foo"][..], &b"\x80foo\n"[..]),
        (&["-P", "-a", "-z", r"^foo"][..], &b"\x80\nfoo\0"[..]),
        (&["-P", "-a", "-z", r"(?m)^foo"][..], &b"\x80\nfoo\0"[..]),
    ] {
        assert_same(
            &run_piped(&lay.grep, &lay.path, args, stdin),
            &run_piped(&lay.sys, &lay.path, args, stdin),
            false,
            &format!("{args:?}"),
        );
    }

    // `grep -R` warns on upward symlink loops without leaving the start directory.
    let top = dir.path().join("top");
    write_tree(
        &top,
        &[("top_hit.txt", "needle\n"), ("sub/deeper/in_tree.txt", "needle\n")],
    );
    symlink("../..", top.join("sub/deeper/up")).unwrap();
    let mut r_child = Command::new(&lay.grep)
        .current_dir(top.join("sub"))
        .env("PATH", &lay.path)
        .env("LC_ALL", "C.UTF-8")
        .env("ZRG_TELEMETRY", "0")
        .env("ZRG_FORCE_SHIM_ZRG", "1")
        .args(["-R", "needle", "."])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let r_st = wait_with_deadline(&mut r_child, Duration::from_secs(5));
    let r_out = r_child.wait_with_output().unwrap();
    assert_eq!(r_st.and_then(|s| s.code()), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&r_out.stdout),
        "./deeper/in_tree.txt:needle\n"
    );
    assert!(
        String::from_utf8_lossy(&r_out.stderr)
            .contains("./deeper/up: warning: recursive directory loop")
    );
}

/// Merged stdout/stderr operand order, invalid-UTF-8 binary warnings, and `/dev/full` write errors match GNU grep.
#[test]
fn shim_merged_streams_binary_utf8_and_dev_full_write_errors() {
    if !system_grep_is_gnu() {
        return;
    }
    let dir = Dir::new("shim_streams_devfull");
    let Some(lay) = layout(&dir) else { return };
    write_tree(dir.path(), &[("f1.txt", "aa\n"), ("f2.txt", "bb\n")]);

    let run_merged = |prog: &Path, args: &[&str]| -> (Option<i32>, String) {
        let (mut reader, writer) = io::pipe().unwrap();
        let writer_err = writer.try_clone().unwrap();
        let mut child = Command::new(prog)
            .current_dir(dir.path())
            .env("PATH", &lay.path)
            .env("LC_ALL", "C.UTF-8")
            .env("ZRG_TELEMETRY", "0")
            .env("ZRG_FORCE_SHIM_ZRG", "1")
            .args(args)
            .stdout(writer)
            .stderr(writer_err)
            .spawn()
            .unwrap();
        let mut merged = Vec::new();
        reader.read_to_end(&mut merged).unwrap();
        (
            child.wait().unwrap().code(),
            String::from_utf8_lossy(&merged)
                .replace(&prog.display().to_string(), "GREP"),
        )
    };

    for operands in [
        &["-H", "-E", ".", "f1.txt", "missingQ.txt"][..],
        &["-H", "-E", ".", "missingQ.txt", "f1.txt"],
        &["-H", "-E", ".", "f1.txt", "missingQ.txt", "f2.txt"],
    ] {
        assert_eq!(
            run_merged(&lay.grep, operands),
            run_merged(&lay.sys, operands),
            "{operands:?}"
        );
    }

    if unsafe { libc::geteuid() } != 0 {
        let dtree = dir.path().join("dtree");
        write_tree(&dtree, &[("a_ok.txt", "ab\n"), ("z_bad.txt", "ab\n")]);
        fs::set_permissions(
            dtree.join("z_bad.txt"),
            fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        let (gnu, shim) = (
            run_merged(&lay.sys, &["-r", "ab", "dtree"]),
            run_merged(&lay.grep, &["-r", "ab", "dtree"]),
        );
        fs::set_permissions(
            dtree.join("z_bad.txt"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert_eq!((shim.0, sort_lines(&shim.1)), (gnu.0, sort_lines(&gnu.1)));
    }

    let utf8_root = dir.path().join("utf8_bin_probe");
    fs::create_dir_all(&utf8_root).unwrap();
    let mut payload = b"clean filler line without match\n".repeat(18_500);
    payload.extend_from_slice(b"HIT_BAD_UTF8 \x80\xff tail\n");
    let big_bad = utf8_root.join("big_bad.log");
    fs::write(&big_bad, &payload).unwrap();
    fs::write(
        utf8_root.join("z_good.log"),
        b"ctx0\nHIT_BAD_UTF8 clean\nctx1\n",
    )
    .unwrap();
    fs::write(utf8_root.join("nul_rec.bin"), b"HIT_NUL_REC \x80\xff\0")
        .unwrap();

    for args in [
        &["HIT_BAD_UTF8", big_bad.to_str().unwrap()][..],
        &["-rI", "HIT_BAD_UTF8", utf8_root.to_str().unwrap()],
        &["-rzI", "HIT_NUL_REC", utf8_root.to_str().unwrap()],
    ] {
        let got =
            run_prog_lc(&lay.grep, None, &lay.path, "C.UTF-8", true, args);
        let exp =
            run_prog_lc(&lay.sys, None, &lay.path, "C.UTF-8", false, args);
        assert_same(&got, &exp, false, &format!("{args:?}"));
        assert_eq!(got.stderr.is_empty(), exp.stderr.is_empty());
    }

    // A file holding a NUL prints no text at all, so no context separator precedes its notice
    // even when a matching line is also invalid UTF-8.
    fs::write(dir.path().join("sep_ok.txt"), "hit\nz\n").unwrap();
    for body in
        [&b"q\nhit\xff\0x\n"[..], b"q\nhit\xffx\nq\n\0\n", b"q\nhit\xffx\n"]
    {
        fs::write(dir.path().join("sep_bin.txt"), body).unwrap();
        let args = ["-C1", "-e", "hit", "sep_ok.txt", "sep_bin.txt"];
        assert_eq!(
            run_merged(&lay.grep, &args),
            run_merged(&lay.sys, &args),
            "{body:?}"
        );
    }

    if Path::new("/dev/full").exists() {
        let probe = dir.path().join("dev_full_probe");
        write_tree(&probe, &[("one.txt", "HIT_DEV_FULL_SMALL\n")]);
        let cache_tmp = dir.path().join("zidx_devfull_cache");
        fs::create_dir_all(&cache_tmp).unwrap();
        let probe_s = probe.to_str().unwrap();

        let run_devfull = |prog: &Path, args: &[&str]| {
            let devfull =
                fs::OpenOptions::new().write(true).open("/dev/full").unwrap();
            Command::new(prog)
                .env("PATH", &lay.path)
                .env("LC_ALL", "C")
                .env("ZRG_TELEMETRY", "0")
                .env("ZRG_FORCE_SHIM_ZRG", "1")
                .env("ZRG_CACHE_DIR", &cache_tmp)
                .args(args)
                .stdout(Stdio::from(devfull))
                .stderr(Stdio::piped())
                .output()
                .unwrap()
        };
        assert_eq!(
            run_devfull(&lay.grep, &["-rn", "HIT_DEV_FULL_SMALL", probe_s])
                .status
                .code(),
            Some(2)
        );
        assert_eq!(
            run_devfull(
                &lay.grep,
                &["-rn", "-q", "HIT_DEV_FULL_SMALL", probe_s]
            )
            .status
            .code(),
            Some(0)
        );

        let zrg = zrg_bin(&dir);
        assert!(
            Command::new(&zrg)
                .env("ZRG_CACHE_DIR", &cache_tmp)
                .args(["--zrg-warm", probe_s])
                .output()
                .unwrap()
                .status
                .success()
        );
        for args in [
            &["HIT_DEV_FULL_SMALL", probe_s][..],
            &["--no-index", "--files", "-j1", probe_s],
            &["--version"],
        ] {
            assert_eq!(
                run_devfull(&zrg, args).status.code(),
                Some(2),
                "{args:?}"
            );
        }
        let _ = Command::new(&zrg)
            .env("ZRG_CACHE_DIR", &cache_tmp)
            .args(["--zrg-watch-internal", "--stop-all"])
            .output();
    }
}

/// Dangling links that `--include`/`--exclude` skip, late NUL bytes under
/// `-I`, `-w -x -o`, and ERE `{[` all behave like GNU grep.
#[test]
fn shim_skipped_links_binary_notice_and_delegated_patterns() {
    if !system_grep_is_gnu() {
        return;
    }
    let dir = Dir::new("shim_gnu_gaps");
    let Some(lay) = layout(&dir) else { return };
    let tree = dir.path().join("t");
    let filler = "filler line here\n".repeat(20_000);
    write_tree(
        &tree,
        &[
            ("links/a.md", "needle\n"),
            ("links/a.txt", "needle\n"),
            ("late/late.bin", &format!("needle\n{filler}x\0y\n{filler}")),
            ("late/plain.txt", "needle\n"),
            (
                "words.txt",
                "foo\n\nfoo bar\n-foo\n\nx\na{\na{1}\na{[1]}\nbar{x\n {x\n{x\n",
            ),
        ],
    );
    for link in ["gone.txt", "gone.md"] {
        symlink("nope", tree.join("links").join(link)).unwrap();
    }
    symlink("loop.txt", tree.join("links/loop.txt")).unwrap();

    // Compares exit code, stdout and stderr, ignoring order and the name
    // that each program reports for itself.
    let check = |args: &[&str], force: bool| {
        let run = |prog: &Path, fz: bool| {
            run_prog_lc(prog, Some(&tree), &lay.path, "C", fz, args)
        };
        let (got, exp) = (run(&lay.grep, force), run(&lay.sys, false));
        let ctx = format!("{args:?}");
        assert_same(&got, &exp, true, &ctx);
        let errs = |o: &Output, prog: &Path| {
            let name = format!("{}: ", prog.display());
            sort_lines(&String::from_utf8_lossy(&o.stderr).replace(&name, ""))
        };
        assert_eq!(errs(&got, &lay.grep), errs(&exp, &lay.sys), "{ctx}");
        got
    };

    // Single root exercises the parallel walk (`main.rs`); two roots exercise
    // the sequential walk (`haystack.rs`).
    for roots in [&["links"][..], &["links", "links"][..]] {
        let a = [&["-R", "--include=a.*", "needle"][..], roots].concat();
        let skipped = check(&a, true);
        assert_eq!(
            (skipped.status.code(), skipped.stderr.len()),
            (Some(0), 0)
        );
        let b = [&["-R", "--include=*.md", "needle"][..], roots].concat();
        check(&b, true);
        let c = [&["-R", "--exclude=gone*", "needle"][..], roots].concat();
        check(&c, true);
    }
    // A link named on the command line is opened before the rules apply.
    check(&["-r", "--include=*.md", "needle", "links/gone.txt"], false);

    for mode in ["-rI", "-rIn", "-rIc", "-rIl", "-rIo", "-rIh"] {
        check(&[mode, "needle", "late"], true);
    }
    for pat in [".*", ".", "foo", "x*", "-*"] {
        check(&["-w", "-x", "-o", "-n", pat, "words.txt"], false);
    }
    for pat in ["{[^a]", "a{[1]}", "a{[^b]", "({[1])"] {
        check(&["-E", "-n", pat, "words.txt"], false);
    }
    check(&["-E", "-w", "-n", "{x", "words.txt"], false);

    #[cfg(unix)]
    if unsafe { libc::geteuid() } != 0 {
        use std::os::unix::fs::PermissionsExt;
        let pg = tree.join("pgdata");
        std::fs::create_dir_all(&pg).unwrap();
        std::fs::write(pg.join("secret.txt"), "needle\n").unwrap();
        std::fs::set_permissions(&pg, std::fs::Permissions::from_mode(0o000))
            .unwrap();
        let ex = check(&["-rn", "--exclude-dir=pgdata", "needle", "."], true);
        std::fs::set_permissions(&pg, std::fs::Permissions::from_mode(0o700))
            .unwrap();
        assert_eq!((ex.status.code(), ex.stderr.len()), (Some(0), 0));
    }
}

/// `-q -m N` still reports missing operands, `-P -w` wraps patterns with unbalanced parentheses, and
/// context separators around invalid UTF-8 lines all match GNU grep.
#[test]
fn shim_quiet_max_count_pcre2_word_and_invalid_utf8_context() {
    if !system_grep_is_gnu() {
        return;
    }
    let dir = Dir::new("shim_wave_gaps");
    let Some(lay) = layout(&dir) else { return };
    write_tree(dir.path(), &[("a", "foo\n"), ("p", "a b\n)\n) (\nx) y\n")]);
    let check = |args: &[&str], force: bool| {
        let run = |prog: &Path, fz: bool| {
            let cwd = Some(dir.path());
            run_prog_lc(prog, cwd, &lay.path, "C.UTF-8", fz, args)
        };
        let (got, exp) = (run(&lay.grep, force), run(&lay.sys, false));
        let ctx = format!("{args:?}");
        assert_same(&got, &exp, false, &ctx);
        assert_eq!(got.stderr.is_empty(), exp.stderr.is_empty(), "{ctx}");
        got.status.code()
    };

    // GNU grep 3.11 exits 0 as soon as `-q` matches `a` (including `-rqc`); GNU grep 3.12 opens `missing` and exits 2.
    assert!(matches!(
        check(&["-rqc", "-m2", "foo", "a", "missing"], false),
        Some(0 | 2)
    ));
    assert!(matches!(
        check(&["-q", "-m2", "foo", "a", "missing"], false),
        Some(0 | 2)
    ));
    assert_eq!(check(&["-rq", "-m1", "foo", "a", "missing"], true), Some(0));

    #[cfg(feature = "pcre2")]
    assert_eq!(
        check(&["-n", "-P", "-w", ")([[:space:]]", "p"], true),
        Some(0)
    );

    fs::create_dir(dir.path().join("u")).unwrap();
    for body in [
        &b"foo\n\xff\nx"[..],
        b"\xff\nx",
        b"q\nfoo\n\xff\nx",
        b"q\n\xff\nfoo\nx",
        b"foo\n\xff\nx\n",
    ] {
        fs::write(dir.path().join("u/f"), body).unwrap();
        check(&["-r", "-v", "-A2", "foo", "u"], true);
    }
}

/// In UTF-8 locales, GNU grep has two matchers that disagree on invalid UTF-8.
/// Which one is in charge depends on the pattern and flags. glibc's takes the 4
/// to 6 byte sequences for code points past U+10FFFF for a character, and
/// sometimes surrogates.
#[test]
fn grep_shim_invalid_utf8() {
    if !system_grep_is_gnu() {
        return;
    }
    let dir = Dir::new("shim_invalid_utf8");
    let Some(l) = layout(&dir) else { return };
    let mut hay = vec![];
    for seq in [
        &b"\xf4\x8f\xbf\xbf"[..],
        b"\xf4\x90\x80\x80",
        b"\xf7\xbf\xbf\xbf",
        b"\xf8\x87\x80\x80\x80",
        b"\xf8\x88\x80\x80\x80",
        b"\xfc\x84\x80\x80\x80\x80",
        b"\xfd\xbf\xbf\xbf\xbf\xbf",
        b"\xf4\x90\x80",
        b"\xed\xa0\x80",
        b"\xe2\x82",
        b"\xff",
        b"a",
    ] {
        hay.extend([b"x", seq, b"y\n", seq, b"\n"].concat());
        hay.extend([b"b ", seq, b"\n", seq, seq, b" a\n"].concat());
    }
    dir.create_bytes("hay", &hay);
    dir.create_bytes("text", b"abc\nb\n");
    let check = |lc: &str, args: &[&str], force: bool| {
        let run = |prog, fz| {
            run_prog_lc(prog, Some(dir.path()), &l.path, lc, fz, args)
        };
        assert_same(
            &run(&l.grep, force),
            &run(&l.sys, false),
            false,
            &format!("{lc} {args:?} (force={force})"),
        );
    };
    let pats = [
        "[^a]",
        "^[^a]$",
        "x[^a]y",
        "x[^a-c]*y",
        "x[^a]",
        "x.y",
        ".",
        "..",
        "^.$",
        ".[^a]",
        "[^a].",
        "^.[^a]$",
        "^[^a].$",
        "b.*[^a]",
        ".[a-c]*",
        ".[0-9]*",
        ".[ab]*",
        "^.*[a-c]*$",
        "b .",
        ". a",
        ".*[^b]",
    ];
    let flags =
        ["-n", "-an", "-ac", "-av", "-o", "-ao", "-aob", "-aw", "-aow", "-ax"];
    for lc in ["C.UTF-8", "C"] {
        for pat in pats {
            for flag in flags {
                let force = !((flag.contains('o')
                    || (lc != "C" && flag.contains('w')))
                    && pat.contains(['*', '?', '^', '$']));
                check(lc, &[flag, "-e", pat, "hay"], force);
            }
        }
        check(lc, &["-ai", "-e", ".[^x]", "hay"], true);
        check(lc, &["-aio", "-e", "x.", "hay"], true);
        check(lc, &["-a", "-e", "x.$", "-e", "[^a]b", "hay"], true);
        // There is no empty line after the last one.
        check(lc, &["-nxE", "-e", ".*[^a-c]?", "hay", "text"], true);
        check(lc, &["-cxE", "-e", "z?[^a-c]?.?", "text"], true);
    }
}

/// Non-TTY stdin pipelines, `-` operands, and small 1–2 file invocations
/// accelerate through `zrg` (`rg_exec`) with byte-identical GNU `grep` output.
#[test]
fn shim_stdin_pipelines_and_tiny_files_accelerate_through_zrg() {
    if !system_grep_is_gnu() {
        return;
    }
    let dir = Dir::new("shim_stdin_and_tiny");
    let Some(lay) = layout(&dir) else { return };
    let telem = dir.path().join("telem");
    fs::create_dir_all(&telem).unwrap();
    write_tree(
        dir.path(),
        &[("tiny1.txt", "alpha\nbeta\n"), ("tiny2.txt", "beta\ngamma\n")],
    );

    let run_both = |args: &[&str], stdin_opt: Option<&[u8]>| {
        let exec = |prog: &Path, with_telem: bool| {
            let mut cmd = Command::new(prog);
            cmd.current_dir(dir.path())
                .env("PATH", &lay.path)
                .env("LC_ALL", "C.UTF-8")
                .env_remove("POSIXLY_CORRECT")
                .args(args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if with_telem {
                cmd.env("ZRG_TELEMETRY", "1").env("ZRG_TELEMETRY_DIR", &telem);
            } else {
                cmd.env("ZRG_TELEMETRY", "0");
            }
            if let Some(input) = stdin_opt {
                let mut child = cmd.stdin(Stdio::piped()).spawn().unwrap();
                let _ = child.stdin.take().unwrap().write_all(input);
                child.wait_with_output().unwrap()
            } else {
                cmd.output().unwrap()
            }
        };
        let got = exec(&lay.grep, true);
        let exp = exec(&lay.sys, false);
        let norm = |b: &[u8], p: &Path| {
            String::from_utf8_lossy(b)
                .replace(&format!("{}: ", p.display()), "GREP: ")
        };
        assert_eq!(got.status.code(), exp.status.code(), "{args:?}");
        assert_eq!(got.stdout, exp.stdout, "stdout {args:?}");
        // GNU grep 3.12 added `binary file matches` on stderr for `-m1 -l` whereas GNU grep 3.11
        // left stderr empty on `-m1 -l`.
        if !(args == ["-m1", "-l", "a"] && exp.stderr.is_empty()) {
            assert_eq!(
                norm(&got.stderr, &lay.grep),
                norm(&exp.stderr, &lay.sys),
                "stderr {args:?}"
            );
        }
    };

    for (args, input) in [
        (&["beta"][..], Some(&b"alpha\nbeta\ngamma\n"[..])),
        (&["-n", "-i", "-E", "BETA|DELTA"], Some(b"alpha\nbeta\n")),
        (&["-H", "beta"], Some(b"alpha\nbeta\n")),
        (&["-l", "beta"], Some(b"alpha\nbeta\n")),
        (&["-c", "beta"], Some(b"alpha\nbeta\n")),
        (&["-q", "beta"], Some(b"beta\nrest\n")),
        (&["beta", "-"], Some(b"alpha\nbeta\n")),
        (&["beta", "-", "tiny2.txt"], Some(b"beta_stdin\n")),
        (&["beta", "tiny2.txt", "-"], Some(b"beta_stdin\n")),
        (&["-r", "beta", "-"], Some(b"beta_stdin\n")),
        (&["a"], Some(b"a\0b\n")),
        (&["-H", "a"], Some(b"a\0b\n")),
        (&["-l", "a"], Some(b"a\0b\n")),
        (&["-m1", "-l", "a"], Some(b"a\0b\n")),
        (&["beta", "tiny1.txt"], None),
        (&["-n", "beta", "tiny1.txt", "tiny2.txt"], None),
    ] {
        run_both(args, input);
    }

    let events = fs::read_to_string(telem.join("events.tsv")).unwrap();
    assert!(
        !events.contains("delegated"),
        "expected 0 shim delegations, got:\n{events}"
    );
    assert_eq!(
        events
            .lines()
            .filter(|l| l.contains("\tgrep\tsingle_or_seq\t"))
            .count(),
        16,
        "expected all 16 stdin/tiny-file calls to execute natively via zrg:\n{events}"
    );
}

#[test]
fn shim_self_appending_closed_fds_and_sigpipe_parity() {
    use std::fs::OpenOptions;
    use std::os::unix::process::{CommandExt, ExitStatusExt};

    if !system_grep_is_gnu() {
        return;
    }
    let dir = Dir::new("shim_h1_fds_sigpipe");
    let Some(lay) = layout(&dir) else { return };

    // 1. H1: Self-appending output (`grep -v zz f >> f`, `< f >> f`, `grep -r . >> ./out`) -> exit 2.
    let f_path = dir.path().join("self.txt");
    fs::write(&f_path, "alpha\nbeta\n").unwrap();
    let append_out =
        || OpenOptions::new().create(true).append(true).open(&f_path).unwrap();

    let out1 = Command::new(&lay.grep)
        .current_dir(dir.path())
        .env("PATH", &lay.path)
        .env("LC_ALL", "C")
        .env("ZRG_TELEMETRY", "0")
        .args(["-v", "zz", "self.txt"])
        .stdout(Stdio::from(append_out()))
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out1.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out1.stderr).contains("is also the output"),
        "stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(fs::metadata(&f_path).unwrap().len() < 256);

    for extra in [&[][..], &["-"][..]] {
        let out_stdin = Command::new(&lay.grep)
            .current_dir(dir.path())
            .env("PATH", &lay.path)
            .env("LC_ALL", "C")
            .env("ZRG_TELEMETRY", "0")
            .args(["-v", "zz"])
            .args(extra)
            .stdin(Stdio::from(fs::File::open(&f_path).unwrap()))
            .stdout(Stdio::from(append_out()))
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(out_stdin.status.code(), Some(2), "extra={extra:?}");
        assert!(
            String::from_utf8_lossy(&out_stdin.stderr)
                .contains("is also the output"),
            "stderr={}",
            String::from_utf8_lossy(&out_stdin.stderr)
        );
    }

    let rec_out_path = dir.path().join("out");
    let rec_append = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&rec_out_path)
        .unwrap();
    let out_rec = Command::new(&lay.grep)
        .current_dir(dir.path())
        .env("PATH", &lay.path)
        .env("LC_ALL", "C")
        .env("ZRG_TELEMETRY", "0")
        .args(["-r", "alpha", "."])
        .stdout(Stdio::from(rec_append))
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out_rec.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out_rec.stderr)
            .contains("is also the output"),
        "stderr={}",
        String::from_utf8_lossy(&out_rec.stderr)
    );

    // 2. Closed fd 0 / fd 1 parity against `/usr/bin/grep`.
    for (args, close_fd, want_code) in [
        (&["alpha", "self.txt"][..], 1, 2),
        (&["alpha"][..], 0, 2),
        (&["alpha", "self.txt"][..], 0, 0),
        (&["-q", "alpha", "self.txt"][..], 1, 0),
    ] {
        let run_closed = |prog: &Path| {
            let mut cmd = Command::new(prog);
            cmd.current_dir(dir.path())
                .env("PATH", &lay.path)
                .env("LC_ALL", "C")
                .env("ZRG_TELEMETRY", "0")
                .args(args)
                .stderr(Stdio::piped());
            unsafe {
                cmd.pre_exec(move || {
                    libc::close(close_fd);
                    Ok(())
                });
            }
            cmd.output().unwrap()
        };
        let got = run_closed(&lay.grep);
        let exp = run_closed(&lay.sys);
        assert_eq!(
            got.status.code(),
            Some(want_code),
            "{args:?} fd={close_fd}"
        );
        assert_eq!(
            got.status.code(),
            exp.status.code(),
            "{args:?} fd={close_fd}"
        );
    }

    // 3. Default SIGPIPE (signal exit) vs inherited SIG_IGN on SIGPIPE (exit 2 + write error).
    let big_path = dir.path().join("big.txt");
    fs::write(&big_path, "alpha line for sigpipe check\n".repeat(20_000))
        .unwrap();

    let run_broken_pipe = |prog: &Path, ignore_sigpipe: bool| {
        let mut cmd = Command::new(prog);
        cmd.current_dir(dir.path())
            .env("PATH", &lay.path)
            .env("LC_ALL", "C")
            .env("ZRG_TELEMETRY", "0")
            .args(["alpha", "big.txt"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        unsafe {
            cmd.pre_exec(move || {
                libc::signal(
                    libc::SIGPIPE,
                    if ignore_sigpipe { libc::SIG_IGN } else { libc::SIG_DFL },
                );
                Ok(())
            });
        }
        let mut child = cmd.spawn().unwrap();
        drop(child.stdout.take());
        let mut stderr = Vec::new();
        if let Some(mut se) = child.stderr.take() {
            let _ = se.read_to_end(&mut stderr);
        }
        let status = child.wait().unwrap();
        (status, stderr)
    };

    let (dfl_status, _) = run_broken_pipe(&lay.grep, false);
    assert_eq!(dfl_status.signal(), Some(libc::SIGPIPE));

    let (ign_got, ign_stderr) = run_broken_pipe(&lay.grep, true);
    let (ign_exp, exp_stderr) = run_broken_pipe(&lay.sys, true);
    assert_eq!(ign_got.code(), Some(2));
    assert_eq!(ign_got.code(), ign_exp.code());
    assert!(
        String::from_utf8_lossy(&ign_stderr).contains("write error"),
        "stderr={}",
        String::from_utf8_lossy(&ign_stderr)
    );
    assert!(
        String::from_utf8_lossy(&exp_stderr).contains("write error"),
        "exp_stderr={}",
        String::from_utf8_lossy(&exp_stderr)
    );

    // `-L` with inherited SIG_IGN on SIGPIPE strips `(os error 32)` to match GNU grep.
    let mut l_cmd = Command::new(&lay.grep);
    l_cmd
        .current_dir(dir.path())
        .env("PATH", &lay.path)
        .env("LC_ALL", "C")
        .env("ZRG_TELEMETRY", "0")
        .env("ZRG_FORCE_SHIM_ZRG", "1")
        .args(["-L", "zzz_nomatch", "big.txt"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        l_cmd.pre_exec(|| {
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
            Ok(())
        });
    }
    let mut l_ch = l_cmd.spawn().unwrap();
    drop(l_ch.stdout.take());
    let l_out = l_ch.wait_with_output().unwrap();
    let l_err = String::from_utf8_lossy(&l_out.stderr);
    assert_eq!(l_out.status.code(), Some(2), "stderr={l_err}");
    assert!(
        l_err.contains("write error: Broken pipe")
            && !l_err.contains("(os error"),
        "stderr={l_err}"
    );
}

fn run_on_pty(
    prog: &Path,
    cwd: &Path,
    path: &str,
    envs: &[(&str, &str)],
    args: &[&str],
) -> (Option<i32>, Vec<u8>, Vec<u8>) {
    use std::os::fd::FromRawFd;
    let (mfd, sfd) = unsafe {
        let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(m >= 0, "posix_openpt failed");
        assert_eq!(libc::grantpt(m), 0);
        assert_eq!(libc::unlockpt(m), 0);
        let name = libc::ptsname(m);
        assert!(!name.is_null(), "ptsname failed");
        let s = libc::open(name, libc::O_RDWR | libc::O_NOCTTY);
        assert!(s >= 0, "open pty slave failed");
        let mut tio: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(s, &mut tio) == 0 {
            tio.c_oflag &= !libc::OPOST;
            let _ = libc::tcsetattr(s, libc::TCSANOW, &tio);
        }
        (m, s)
    };
    let slave = unsafe { fs::File::from_raw_fd(sfd) };
    let mut master = unsafe { fs::File::from_raw_fd(mfd) };
    let mut cmd = Command::new(prog);
    cmd.current_dir(cwd)
        .env("PATH", path)
        .env("LC_ALL", "C.UTF-8")
        .env("TERM", "xterm-256color")
        .env("ZRG_TELEMETRY", "0")
        .env_remove("GREP_COLORS")
        .env_remove("GREP_COLOR")
        .env_remove("NO_COLOR")
        .env_remove("ZRG_FORCE_SHIM_ZRG")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(slave))
        .stderr(Stdio::piped());
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    drop(cmd);
    let mut pty_out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match master.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => pty_out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
            Err(e) => panic!("pty read failed: {e}"),
        }
    }
    let mut err_out = Vec::new();
    if let Some(mut se) = child.stderr.take() {
        let _ = se.read_to_end(&mut err_out);
    }
    let code = child.wait().unwrap().code();
    (code, pty_out, err_out)
}

#[test]
fn shim_pty_color_auto_grep_colors_and_no_color_parity() {
    if !system_grep_is_gnu() {
        return;
    }
    let dir = Dir::new("shim_pty_color");
    let Some(lay) = layout(&dir) else { return };
    write_tree(
        dir.path(),
        &[("single.txt", "alpha beta\n"), ("sub/rec.txt", "alpha beta\n")],
    );

    // 1. Single-file PTY `--color=auto` / `--color` delegates for exact GNU ANSI parity.
    for flag in ["--color=auto", "--color"] {
        let got = run_on_pty(
            &lay.grep,
            dir.path(),
            &lay.path,
            &[("NO_COLOR", "1")],
            &["-n", flag, "alpha", "single.txt"],
        );
        let exp = run_on_pty(
            &lay.sys,
            dir.path(),
            &lay.path,
            &[("NO_COLOR", "1")],
            &["-n", flag, "alpha", "single.txt"],
        );
        assert_eq!((got.0, &got.1), (exp.0, &exp.1), "{flag}");
        assert!(got.1.windows(2).any(|w| w == b"\x1b["));
    }

    // 2. Recursive PTY `--color=auto` with `GREP_COLORS` set delegates for custom palette parity.
    let custom_env =
        [("GREP_COLORS", "mt=01;34:fn=33:ln=36"), ("NO_COLOR", "1")];
    let got_gc = run_on_pty(
        &lay.grep,
        dir.path(),
        &lay.path,
        &custom_env,
        &["-rn", "--color=auto", "alpha", "sub"],
    );
    let exp_gc = run_on_pty(
        &lay.sys,
        dir.path(),
        &lay.path,
        &custom_env,
        &["-rn", "--color=auto", "alpha", "sub"],
    );
    assert_eq!((got_gc.0, &got_gc.1), (exp_gc.0, &exp_gc.1));
    assert!(String::from_utf8_lossy(&got_gc.1).contains("\x1b[01;34m"));

    // 3. Recursive PTY `--color=auto` without `GREP_COLORS` accelerates on `zrg` and ignores `NO_COLOR`.
    let got_rec = run_on_pty(
        &lay.grep,
        dir.path(),
        &lay.path,
        &[("NO_COLOR", "1"), ("ZRG_FORCE_SHIM_ZRG", "1")],
        &["-rn", "--color=auto", "alpha", "sub"],
    );
    assert_eq!(
        got_rec.0,
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&got_rec.2)
    );
    let rec_s = String::from_utf8_lossy(&got_rec.1);
    assert!(
        rec_s.contains("\x1b[")
            && rec_s.contains("sub/rec.txt")
            && rec_s.contains("alpha"),
        "expected colored zrg output on PTY even with NO_COLOR=1, got: {rec_s:?}"
    );

    // 4. Non-TTY piped `--color=auto` stays on `zrg` and emits zero ANSI escapes.
    let piped = run_prog_lc(
        &lay.grep,
        Some(dir.path()),
        &lay.path,
        "C.UTF-8",
        true,
        &["-rn", "--color=auto", "alpha", "sub"],
    );
    assert_eq!(piped.status.code(), Some(0));
    assert!(!piped.stdout.windows(2).any(|w| w == b"\x1b["));
}

#[cfg(feature = "pcre2")]
#[test]
fn shim_pcre2_ascii_digits_parity() {
    if !system_grep_is_gnu() {
        return;
    }
    let dir = Dir::new("shim_pcre2_digits");
    let Some(lay) = layout(&dir) else { return };
    write_tree(
        dir.path(),
        &[
            ("arab.txt", "\u{0662}\n"),
            ("arab_inline.txt", "a\u{0661}b\n"),
            ("ascii.txt", "7\n"),
            ("lit_d.txt", "\\d\n"),
            ("lit_7.txt", "\\7\n"),
            ("q_lit.txt", "\\7\n"),
            ("word.txt", "abc\n"),
        ],
    );
    for (pat, force) in [
        (r"\d", true),
        (r"\D", true),
        (r"\\d", true),
        (r"\\\d", true),
        (r"(*UCP)\d", false),
        (r"(*UCP)\D", false),
        (r"(?-a)\d", false),
        (r"(?-aD)\d", false),
        (r"(?i-a)\d", false),
        (r"[\d]", true),
        (r"[^\d]", true),
        (r"[\D]", true),
        (r"[^\D]", true),
        (r"[a-\d]", true),
        (r"\Q\d\E", true),
        (r"\Q\\E\d", true),
        (r"(?#\d)\d", true),
        ("[[:digit:]]", false),
        (r"\w", false),
        ("(?x)\\d # \\d", true),
    ] {
        for f in [
            "arab.txt",
            "arab_inline.txt",
            "ascii.txt",
            "lit_d.txt",
            "lit_7.txt",
            "q_lit.txt",
            "word.txt",
        ] {
            let args = ["-P", "-n", pat, f];
            let got = run_prog_lc(
                &lay.grep,
                Some(dir.path()),
                &lay.path,
                "C.UTF-8",
                force,
                &args,
            );
            let exp = run_prog_lc(
                &lay.sys,
                Some(dir.path()),
                &lay.path,
                "C.UTF-8",
                false,
                &args,
            );
            assert_same(
                &got,
                &exp,
                false,
                &format!("{pat} on {f} (force={force})"),
            );
        }
    }
    for pat in
        [r"(?-a)\d", r"(?-aD)\d", r"(*UCP)\d", r"[\D]", r"[^\D]", r"[a-\d]"]
    {
        let input = "a\u{0661}b\n".as_bytes();
        assert_same(
            &run_piped(&lay.grep, &lay.path, &["-P", pat], input),
            &run_piped(&lay.sys, &lay.path, &["-P", pat], input),
            false,
            &format!("piped {pat}"),
        );
    }
}

#[test]
fn shim_force_zrg_probe_cache_and_small_file_delegation() {
    if !system_grep_is_gnu() {
        return;
    }
    let dir = Dir::new("shim_force_probe_small");
    let Some(lay) = layout(&dir) else { return };
    let zrg = zrg_bin(&dir);
    let shim = ensure_shim(&zrg);

    // 1. `ZRG_FORCE_SHIM_ZRG=1` accelerates valid BRE backreferences (`\(ab\)\1`) natively
    //    and refuses invalid unbound backreferences (`\1`) loudly with exit 99.
    write_tree(dir.path(), &[("small.txt", "abab\n")]);
    let native_br = run_prog_lc(
        &lay.grep,
        Some(dir.path()),
        &lay.path,
        "C.UTF-8",
        true,
        &[r"\(ab\)\1", "small.txt"],
    );
    assert_eq!(
        (native_br.status.code(), &native_br.stdout[..]),
        (Some(0), &b"abab\n"[..])
    );
    let refused = run_prog_lc(
        &lay.grep,
        Some(dir.path()),
        &lay.path,
        "C.UTF-8",
        true,
        &[r"\1", "small.txt"],
    );
    assert_eq!(refused.status.code(), Some(99));
    assert!(
        String::from_utf8_lossy(&refused.stderr)
            .contains("zrg-grep-shim: ZRG_FORCE_SHIM_ZRG=1 refused delegation (bre_complex"),
        "stderr={}",
        String::from_utf8_lossy(&refused.stderr)
    );

    // 2. Non-sibling `ZRG_BIN` and `PATH` installs populate multi-slot `ZRGPRB03` cache,
    // while trusted sibling `zrg` (non-`-P`) skips `.shim_zrg_probe` completely.
    let (shim_only, sib_fast, sib_cache, zbin1, zbin2, pcache) = (
        dir.path().join("shim_only"),
        dir.path().join("sib_fast"),
        dir.path().join("sib_cache"),
        dir.path().join("zbin1"),
        dir.path().join("zbin2"),
        dir.path().join("probe_cache"),
    );
    for d in [&shim_only, &sib_fast, &sib_cache, &zbin1, &zbin2, &pcache] {
        fs::create_dir_all(d).unwrap();
    }
    fs::copy(&shim, shim_only.join("grep")).unwrap();
    fs::set_permissions(
        shim_only.join("grep"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    for (src, dst) in
        [(&shim, sib_fast.join("grep")), (&zrg, sib_fast.join("zrg"))]
    {
        fs::copy(src, &dst).unwrap();
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o755)).unwrap();
    }
    for dst in [zbin1.join("zrg"), zbin2.join("zrg")] {
        fs::copy(&zrg, &dst).unwrap();
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let big_txt = dir.path().join("big.txt");
    fs::write(&big_txt, format!("{}needle\n", "filler line\n".repeat(48_000)))
        .unwrap();
    assert!(fs::metadata(&big_txt).unwrap().len() >= 524_288);

    let out_sib = Command::new(sib_fast.join("grep"))
        .env("PATH", lay.sys.parent().unwrap())
        .env("ZRG_CACHE_DIR", &sib_cache)
        .env("ZRG_FORCE_SHIM_ZRG", "1")
        .env("LC_ALL", "C.UTF-8")
        .args(["-c", "needle", big_txt.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        (out_sib.status.code(), &out_sib.stdout[..]),
        (Some(0), &b"1\n"[..])
    );
    assert!(!sib_cache.join(".shim_zrg_probe").exists());

    let out_zb = Command::new(shim_only.join("grep"))
        .env("PATH", lay.sys.parent().unwrap())
        .env("ZRG_BIN", zbin1.join("zrg"))
        .env("ZRG_CACHE_DIR", &pcache)
        .env("ZRG_FORCE_SHIM_ZRG", "1")
        .env("LC_ALL", "C.UTF-8")
        .args(["-c", "needle", big_txt.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        (out_zb.status.code(), &out_zb.stdout[..]),
        (Some(0), &b"1\n"[..])
    );

    let path_non_sib = format!(
        "{}:{}:{}",
        shim_only.display(),
        zbin2.display(),
        lay.sys.parent().unwrap().display()
    );
    let out_path = Command::new(shim_only.join("grep"))
        .env("PATH", &path_non_sib)
        .env("ZRG_CACHE_DIR", &pcache)
        .env("ZRG_FORCE_SHIM_ZRG", "1")
        .env("LC_ALL", "C.UTF-8")
        .args(["-c", "needle", big_txt.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        (out_path.status.code(), &out_path.stdout[..]),
        (Some(0), &b"1\n"[..])
    );

    let probe_bytes = fs::read(pcache.join(".shim_zrg_probe")).unwrap();
    assert_eq!(&probe_bytes[..8], b"ZRGPRB03");
    assert_eq!(probe_bytes.len(), 8 + 8 * 48);
    // Both `zbin2/zrg` (slot 0) and `zbin1/zrg` (slot 1) remain present in the MRU table.
    assert_ne!(probe_bytes[8 + 40] & 1, 0);
    assert_ne!(probe_bytes[8 + 48 + 40] & 1, 0);

    let xdg_cache = dir.path().join("xdg_cache");
    fs::create_dir_all(&xdg_cache).unwrap();
    let out_xdg = Command::new(shim_only.join("grep"))
        .env("PATH", &path_non_sib)
        .env_remove("ZRG_CACHE_DIR")
        .env("XDG_CACHE_HOME", &xdg_cache)
        .env("ZRG_FORCE_SHIM_ZRG", "1")
        .env("LC_ALL", "C.UTF-8")
        .args(["-c", "needle", big_txt.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        (out_xdg.status.code(), &out_xdg.stdout[..]),
        (Some(0), &b"1\n"[..])
    );
    assert_eq!(
        &fs::read(xdg_cache.join("zrg/v2/.shim_zrg_probe")).unwrap()[..8],
        b"ZRGPRB03"
    );

    // 3. Small explicit files (`1..=8` files totaling `< 256 KiB`, or `< 512 KiB` when
    // case-sensitive & non-PCRE2) and seekable `< 256 KiB` `stdin` fast-delegate via single
    // `execvp` to system `grep`, while `>= 256–512 KiB` files, pipes, and `-r` route to `zrg`.
    let broken_zrg_dir = dir.path().join("broken_sib");
    fs::create_dir_all(&broken_zrg_dir).unwrap();
    fs::copy(&shim, broken_zrg_dir.join("grep")).unwrap();
    fs::set_permissions(
        broken_zrg_dir.join("grep"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::write(
        broken_zrg_dir.join("zrg"),
        b"#!/bin/sh\n# ZRG_CORE_RELEASE_BINARY_MKR_V01\nexit 77\n",
    )
    .unwrap();
    fs::set_permissions(
        broken_zrg_dir.join("zrg"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    write_tree(
        dir.path(),
        &[
            ("small2.txt", "abab\n"),
            (
                "mid300k.txt",
                &format!("{}abab\n", "filler line\n".repeat(25_000)),
            ),
        ],
    );
    let run_broken = |args: &[&str]| {
        Command::new(broken_zrg_dir.join("grep"))
            .current_dir(dir.path())
            .env("PATH", lay.sys.parent().unwrap())
            .env("ZRG_CACHE_DIR", &pcache)
            .env("ZRG_TELEMETRY", "0")
            .env("LC_ALL", "C.UTF-8")
            .args(args)
            .output()
            .unwrap()
    };
    let forced_hits_sib = Command::new(broken_zrg_dir.join("grep"))
        .current_dir(dir.path())
        .env("PATH", lay.sys.parent().unwrap())
        .env("ZRG_CACHE_DIR", &pcache)
        .env("ZRG_TELEMETRY", "0")
        .env("ZRG_FORCE_SHIM_ZRG", "1")
        .env("LC_ALL", "C.UTF-8")
        .args(["abab", "small.txt"])
        .status()
        .unwrap();
    assert_eq!(forced_hits_sib.code(), Some(77));
    for args in [
        &["abab", "small.txt"][..],
        &["-h", "abab", "small.txt", "small2.txt"],
        &["abab", "mid300k.txt"],
    ] {
        let out = run_broken(args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "expected sys grep for {args:?}"
        );
    }
    assert_eq!(
        run_broken(&["-i", "abab", "mid300k.txt"]).status.code(),
        Some(77)
    );
    assert_eq!(run_broken(&["needle", "big.txt"]).status.code(), Some(77));

    let seek_in = Command::new(broken_zrg_dir.join("grep"))
        .current_dir(dir.path())
        .env("PATH", lay.sys.parent().unwrap())
        .env("ZRG_CACHE_DIR", &pcache)
        .env("ZRG_TELEMETRY", "0")
        .env("LC_ALL", "C.UTF-8")
        .arg("abab")
        .stdin(Stdio::from(
            fs::File::open(dir.path().join("small.txt")).unwrap(),
        ))
        .output()
        .unwrap();
    assert_eq!(
        (seek_in.status.code(), &seek_in.stdout[..]),
        (Some(0), &b"abab\n"[..])
    );

    let mut pipe_ch = Command::new(broken_zrg_dir.join("grep"))
        .current_dir(dir.path())
        .env("PATH", lay.sys.parent().unwrap())
        .env("ZRG_CACHE_DIR", &pcache)
        .env("ZRG_TELEMETRY", "0")
        .env("LC_ALL", "C.UTF-8")
        .arg("abab")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    pipe_ch.stdin.take().unwrap().write_all(b"abab\n").unwrap();
    let pipe_out = pipe_ch.wait_with_output().unwrap();
    assert_eq!(
        (pipe_out.status.code(), &pipe_out.stdout[..]),
        (Some(0), &b"abab\n"[..])
    );

    // Piped `-q` and `-l` now stream in-process (`Done(0)`) even while the pipe writer stays open and `zrg` is broken!
    for (flag, expected_out) in
        [("-q", &b""[..]), ("-l", &b"(standard input)\n"[..])]
    {
        let mut early_ch = Command::new(broken_zrg_dir.join("grep"))
            .current_dir(dir.path())
            .env("PATH", lay.sys.parent().unwrap())
            .env("ZRG_CACHE_DIR", &pcache)
            .env("ZRG_TELEMETRY", "0")
            .env("LC_ALL", "C.UTF-8")
            .args([flag, "abab"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut hold_open = early_ch.stdin.take().unwrap();
        hold_open.write_all(b"abab\n").unwrap();
        hold_open.flush().unwrap();
        // Wait BEFORE dropping `hold_open` to prove `grep -q` / `grep -l` exits immediately without waiting for pipe EOF!
        let st = early_ch.wait().unwrap();
        assert_eq!(st.code(), Some(0), "streaming piped {flag} failed");
        drop(hold_open);
        let mut out_bytes = Vec::new();
        early_ch.stdout.take().unwrap().read_to_end(&mut out_bytes).unwrap();
        assert_eq!(&out_bytes[..], expected_out);
    }

    // `-m1` (without `-a`) on piped stdin still delegates to `zrg` (`exit 77` on broken `zrg`) for binary-notice parity.
    let mut pipe_m1_ch = Command::new(broken_zrg_dir.join("grep"))
        .current_dir(dir.path())
        .env("PATH", lay.sys.parent().unwrap())
        .env("ZRG_CACHE_DIR", &pcache)
        .env("ZRG_TELEMETRY", "0")
        .env("LC_ALL", "C.UTF-8")
        .args(["-m1", "abab"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    pipe_m1_ch.stdin.take().unwrap().write_all(b"abab\n").unwrap();
    assert_eq!(pipe_m1_ch.wait().unwrap().code(), Some(77));

    // 4. Explicit large-file `-I` (`--binary-files=without-match`) accelerates via `zrg`.
    #[cfg(feature = "pcre2")]
    {
        let mut bin_big = b"filler line\n".repeat(48_000);
        bin_big.extend_from_slice(b"needle\0tail\n");
        let big_bin = dir.path().join("big_bin.dat");
        fs::write(&big_bin, &bin_big).unwrap();
        for f in [big_txt.to_str().unwrap(), big_bin.to_str().unwrap()] {
            for force in [false, true] {
                let args = ["-I", "needle", f];
                assert_same(
                    &run_prog_lc(
                        &lay.grep, None, &lay.path, "C.UTF-8", force, &args,
                    ),
                    &run_prog_lc(
                        &lay.sys, None, &lay.path, "C.UTF-8", false, &args,
                    ),
                    false,
                    &format!("-I {f} force={force}"),
                );
            }
        }
    }
}

#[test]
fn shim_expanded_zrg_acceleration_l_f_bre_intervals_and_ctx0() {
    if !system_grep_is_gnu() {
        return;
    }
    let dir = Dir::new("shim_expanded_accel");
    let Some(lay) = layout(&dir) else { return };
    write_tree(
        dir.path(),
        &[
            ("hit.txt", "alpha\naaa\nabab\ncrlf\r\n"),
            ("miss.txt", "omega\n"),
            ("miss2.txt", "zeta\n"),
            ("empty.pat", ""),
            ("multi.pat", "alpha\nomegX\n"),
            ("blankline.pat", "nope\n\n"),
            ("crlf.pat", "crlf\r\n"),
            ("pcre.pat", "\\d+\n"),
            ("tree/h.txt", "alpha\n"),
            ("tree/m.txt", "omega\n"),
        ],
    );
    fs::write(dir.path().join("bin_hit.dat"), b"alpha\0tail\n").unwrap();
    fs::write(dir.path().join("bin_miss.dat"), b"omega\0tail\n").unwrap();
    fs::write(dir.path().join("bad_utf8.pat"), b"alpha\n\xff\n").unwrap();

    let check = |args: &[&str], sort: bool, force: bool| {
        let got = run_prog_lc(
            &lay.grep,
            Some(dir.path()),
            &lay.path,
            "C.UTF-8",
            force,
            args,
        );
        let exp = run_prog_lc(
            &lay.sys,
            Some(dir.path()),
            &lay.path,
            "C.UTF-8",
            false,
            args,
        );
        assert_same(&got, &exp, sort, &format!("{args:?} (force={force})"));
        assert_eq!(
            got.stderr.is_empty(),
            exp.stderr.is_empty(),
            "stderr mismatch for {args:?}"
        );
    };

    for (args, sort, force) in [
        // `--binary-files=binary`
        (&["--binary-files=binary", "alpha", "bin_hit.dat"][..], false, true),
        (&["--binary-files=binary", "alpha", "bin_miss.dat"], false, true),
        // Zero context (`-C 0`, `-A 0`, `-B 0`, `-0`, override `-C 2 -A 0`)
        (&["-C", "0", "alpha", "hit.txt", "miss.txt"], false, true),
        (&["-A", "0", "-B", "0", "-0", "alpha", "hit.txt"], false, true),
        (&["-C", "2", "-A", "0", "aaa", "hit.txt"], false, true),
        (&["-R", "-C", "0", "alpha", "tree"], true, true),
        (&["-o", "-C", "0", "alpha", "hit.txt"], false, true),
        // BRE interval quantifiers
        (&["-n", r"a\{3\}", "hit.txt"], false, true),
        (&["-n", r"a\{2,\}", "hit.txt"], false, true),
        (&["-n", r"a\{2,3\}", "hit.txt"], false, true),
        (&["-n", r"\(ab\)\{2\}", "hit.txt"], false, true),
        // `-L` / `--files-without-match`
        (&["-L", "alpha", "hit.txt"], false, true),
        (&["-L", "alpha", "miss.txt"], false, true),
        (&["-L", "alpha", "hit.txt", "miss.txt"], false, true),
        (&["-L", "alpha", "miss.txt", "miss2.txt"], false, true),
        (&["-L", "alpha", "bin_hit.dat", "bin_miss.dat"], false, true),
        (&["-a", "-L", "alpha", "bin_hit.dat", "bin_miss.dat"], false, true),
        (&["-q", "-L", "alpha", "hit.txt", "miss.txt"], false, true),
        (&["-q", "-L", "alpha", "miss.txt"], false, true),
        (&["-L", "-Z", "alpha", "hit.txt", "miss.txt"], false, true),
        (&["-r", "-L", "alpha", "tree"], true, true),
        (&["-L", "-I", "alpha", "bin_hit.dat", "bin_miss.dat"], false, false),
        // `-f` / `--file`
        (&["-f", "/dev/null", "hit.txt"], false, true),
        (&["-v", "-f", "/dev/null", "hit.txt"], false, true),
        (&["-L", "-f", "/dev/null", "hit.txt", "miss.txt"], false, true),
        (&["-f", "/dev/null", "missing_no_such.txt"], false, true),
        (&["-f", "empty.pat", "hit.txt"], false, true),
        (&["-v", "-f", "empty.pat", "hit.txt"], false, true),
        (&["-n", "-f", "multi.pat", "hit.txt", "miss.txt"], false, true),
        (&["-F", "-n", "-f", "multi.pat", "hit.txt", "miss.txt"], false, true),
        (&["-E", "-n", "-f", "multi.pat", "hit.txt", "miss.txt"], false, true),
        (&["-n", "-f", "blankline.pat", "miss.txt"], false, true),
        (&["-F", "-f", "crlf.pat", "hit.txt"], false, true),
        (&["-f", "bad_utf8.pat", "hit.txt"], false, false),
    ] {
        check(args, sort, force);
    }

    #[cfg(feature = "pcre2")]
    for target in ["hit.txt", "miss.txt"] {
        check(&["-P", "-f", "pcre.pat", target], false, true);
    }

    // `-L` on stdin (hit & miss) with `ZRG_FORCE_SHIM_ZRG=1`, plus `-f -` delegation.
    for (args, input, force) in [
        (&["-L", "alpha"][..], &b"alpha\nbeta\n"[..], true),
        (&["-L", "alpha"][..], &b"omega\nbeta\n"[..], true),
        (&["-f", "-", "hit.txt"][..], &b"alpha\n"[..], true),
    ] {
        let run_in = |prog: &Path, fz: bool| {
            let mut cmd = Command::new(prog);
            cmd.current_dir(dir.path())
                .env("PATH", &lay.path)
                .env("LC_ALL", "C.UTF-8")
                .env("ZRG_TELEMETRY", "0")
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if fz {
                cmd.env("ZRG_FORCE_SHIM_ZRG", "1");
            }
            let mut ch = cmd.spawn().unwrap();
            ch.stdin.take().unwrap().write_all(input).unwrap();
            ch.wait_with_output().unwrap()
        };
        assert_same(
            &run_in(&lay.grep, force),
            &run_in(&lay.sys, false),
            false,
            &format!("stdin {args:?}"),
        );
    }

    // `-I` on a large file (and piped stdin) with an early text match followed
    // by a late NUL byte must match GNU grep exit code 1 (`without-match`).
    let mut late_nul = b"alpha early line\n".to_vec();
    late_nul.extend(std::iter::repeat_n(b'x', 700 * 1024));
    late_nul.extend_from_slice(b"\n\0binary tail\n");
    fs::write(dir.path().join("late_nul.bin"), &late_nul).unwrap();
    let run_file = |prog: &Path, fz: bool| {
        let mut cmd = Command::new(prog);
        cmd.current_dir(dir.path())
            .env("PATH", &lay.path)
            .env("LC_ALL", "C.UTF-8")
            .env("ZRG_TELEMETRY", "0")
            .args(["-I", "alpha", "late_nul.bin"]);
        if fz {
            cmd.env("ZRG_FORCE_SHIM_ZRG", "1");
        }
        cmd.output().unwrap()
    };
    assert_same(
        &run_file(&lay.grep, false),
        &run_file(&lay.sys, false),
        false,
        "grep -I late_nul.bin",
    );

    // `-L` write error on `/dev/full` exits 2 without `(os error N)` suffix.
    if Path::new("/dev/full").exists() {
        let devfull =
            fs::OpenOptions::new().write(true).open("/dev/full").unwrap();
        let out = Command::new(&lay.grep)
            .current_dir(dir.path())
            .env("PATH", &lay.path)
            .env("LC_ALL", "C")
            .env("ZRG_TELEMETRY", "0")
            .env("ZRG_FORCE_SHIM_ZRG", "1")
            .args(["-L", "alpha", "miss.txt"])
            .stdout(Stdio::from(devfull))
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        let err_s = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "stderr={err_s}");
        assert!(
            err_s.contains("write error:") && !err_s.contains("(os error"),
            "stderr={err_s}"
        );
    }

    // GNU grep 3.12 parity edge cases (`-Po '[[:>:]]'`, `-Pw '(?x) ... # comment'`, `-Pw '\Q...'`, `(*ANYCRLF)`).
    #[cfg(feature = "pcre2")]
    if Command::new(&lay.sys)
        .args(["-P", "a"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|o| o.status.code() != Some(2))
    {
        for (args, input, force) in [
            (&["-Po", "[[:>:]]"][..], &b"alpha beta\n"[..], false),
            (&["-Po", r"\Q\E"][..], &b"foo\n"[..], false),
            (&["-L", "-z", "-Z", "alpha"][..], &b"beta\0"[..], true),
            (&["-Pw", "(?x) alpha # trailing"][..], &b"alpha\n"[..], true),
            (&["-Pw", r"\Qalpha+"][..], &b"alpha+\n"[..], true),
            (&["-P", "(*ANYCRLF)hit$"][..], &b"hit\r\n"[..], false),
        ] {
            let run_p = |prog: &Path, fz: bool| {
                let mut cmd = Command::new(prog);
                cmd.current_dir(dir.path())
                    .env("PATH", &lay.path)
                    .env("LC_ALL", "C.UTF-8")
                    .env("ZRG_TELEMETRY", "0")
                    .args(args)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                if fz {
                    cmd.env("ZRG_FORCE_SHIM_ZRG", "1");
                }
                let mut ch = cmd.spawn().unwrap();
                if let Err(e) = ch.stdin.take().unwrap().write_all(input)
                    && e.kind() != std::io::ErrorKind::BrokenPipe
                {
                    panic!("stdin write failed: {e}");
                }
                ch.wait_with_output().unwrap()
            };
            let got = run_p(&lay.grep, force);
            let want = run_p(&lay.sys, false);
            assert_eq!(
                got.status.code(),
                want.status.code(),
                "exit mismatch for {args:?}: got={got:?} want={want:?}"
            );
            if want.status.code() != Some(2) {
                assert_same(&got, &want, false, &format!("pcre2 {args:?}"));
            }
        }
    }

    // `--exclude-dir='a\/'` must not strip `/` and `\` to exclude directory `a`.
    let sub_a = dir.path().join("esc_dir_case/a");
    fs::create_dir_all(&sub_a).unwrap();
    fs::write(sub_a.join("f.txt"), b"hit\n").unwrap();
    assert_same(
        &run_prog_lc(
            &lay.grep,
            Some(dir.path()),
            &lay.path,
            "C.UTF-8",
            false,
            &["-r", r"--exclude-dir=a\/", "hit", "esc_dir_case"],
        ),
        &run_prog_lc(
            &lay.sys,
            Some(dir.path()),
            &lay.path,
            "C.UTF-8",
            false,
            &["-r", r"--exclude-dir=a\/", "hit", "esc_dir_case"],
        ),
        true,
        "--exclude-dir=a\\/",
    );

    // Context precedence (`-A 1 -C 3`, `-A 0 -C 2`, `-B 0 -C 2`) + PCRE2 `\12` & `[\t- ]` line bounds.
    let ctx_file = dir.path().join("ctx_prec.txt");
    fs::write(&ctx_file, b"1\n2\n3\nMATCH\n5\n6\n7\nfoo\nbar\n").unwrap();
    for args in [
        &["-A", "1", "-C", "3", "MATCH", "ctx_prec.txt"][..],
        &["-A", "0", "-C", "2", "MATCH", "ctx_prec.txt"][..],
        &["-B", "0", "-C", "2", "MATCH", "ctx_prec.txt"][..],
        &["-P", r"foo\12bar", "ctx_prec.txt"][..],
        &["-P", r"foo[\t- ]bar", "ctx_prec.txt"][..],
        &["-P", r"[\t-~]+", "ctx_prec.txt"][..],
    ] {
        let force = !args.contains(&"-P") || cfg!(feature = "pcre2");
        assert_same(
            &run_prog_lc(
                &lay.grep,
                Some(dir.path()),
                &lay.path,
                "C.UTF-8",
                force,
                args,
            ),
            &run_prog_lc(
                &lay.sys,
                Some(dir.path()),
                &lay.path,
                "C.UTF-8",
                false,
                args,
            ),
            true,
            &format!("w17 parity {args:?}"),
        );
    }

    // Wave 18 parity: uninstalled `*.UTF-8` locale fallback + PCRE2 `(?#\)` comment caret on invalid UTF-8.
    let utf8_file = dir.path().join("cafe.txt");
    fs::write(&utf8_file, "caf\u{00e9}\n").unwrap();
    assert_same(
        &run_prog_lc(
            &lay.grep,
            Some(dir.path()),
            &lay.path,
            "xx_YY.UTF-8",
            false,
            &["-c", "^....$", "cafe.txt"],
        ),
        &run_prog_lc(
            &lay.sys,
            Some(dir.path()),
            &lay.path,
            "xx_YY.UTF-8",
            false,
            &["-c", "^....$", "cafe.txt"],
        ),
        true,
        "w18 uninstalled *.UTF-8 locale fallback",
    );
    let bad_utf8 = dir.path().join("bad_utf8_caret.bin");
    fs::write(&bad_utf8, b"\xfffoo\n").unwrap();
    let force_pcre = cfg!(feature = "pcre2");
    assert_same(
        &run_prog_lc(
            &lay.grep,
            Some(dir.path()),
            &lay.path,
            "C.UTF-8",
            force_pcre,
            &["-a", "-P", r"(?#\)^foo", "bad_utf8_caret.bin"],
        ),
        &run_prog_lc(
            &lay.sys,
            Some(dir.path()),
            &lay.path,
            "C.UTF-8",
            false,
            &["-a", "-P", r"(?#\)^foo", "bad_utf8_caret.bin"],
        ),
        true,
        "w18 pcre2 comment caret after invalid utf-8",
    );
    assert_same(
        &run_prog_lc(
            &lay.grep,
            Some(dir.path()),
            &lay.path,
            "C.UTF-8",
            false,
            &["-c", "-P", "[[:alpha:]]{4}", "cafe.txt"],
        ),
        &run_prog_lc(
            &lay.sys,
            Some(dir.path()),
            &lay.path,
            "C.UTF-8",
            false,
            &["-c", "-P", "[[:alpha:]]{4}", "cafe.txt"],
        ),
        true,
        "w19 pcre2 posix class non-c locale parity",
    );
}

#[test]
fn shim_utf8_locale_classes_gnu_escapes_icase_and_only_matching_parity() {
    if !system_grep_is_gnu() {
        return;
    }
    let dir = Dir::new("shim_utf8_posix_and_o");
    let Some(lay) = layout(&dir) else { return };

    let mixed = dir.path().join("mixed.bin");
    let mut mixed_bytes = Vec::new();
    for line in [
        &b"plain ascii 1234 12 123 foo bar foobar _foo foo_ foo!bar foo! bar"
            [..],
        "café CAFÉ naïve ²³ ٠١٢٣ _café café_ café!bar café! bar".as_bytes(),
        "5 ² café_² café_5".as_bytes(),
        "İ ı I i K K k ſ S s ß SS éa".as_bytes(),
        &b"bad_utf8 \xff \x80 x\xed\xa0\x80f xaf \xf4\x90\x80\x80 end"[..],
        b"",
        b"ab abc a aaaa",
    ] {
        mixed_bytes.extend_from_slice(line);
        mixed_bytes.push(b'\n');
    }
    fs::write(&mixed, &mixed_bytes).unwrap();

    let nonl = dir.path().join("nonl.txt");
    fs::write(&nonl, b"abc").unwrap();

    let nul = dir.path().join("nul.bin");
    fs::write(&nul, "first\0café 123\nline2\0third\0").unwrap();

    let mixed_s = mixed.to_str().unwrap();
    let nonl_s = nonl.to_str().unwrap();
    let nul_s = nul.to_str().unwrap();

    // Detect whether `en_US.UTF-8` is installed on the host.
    let has_en_us =
        Command::new("locale").arg("-a").output().ok().is_some_and(|o| {
            String::from_utf8_lossy(&o.stdout).lines().any(|l| {
                let low = l.trim().to_ascii_lowercase();
                low == "en_us.utf8" || low == "en_us.utf-8"
            })
        });
    let mut locales = vec!["C", "C.UTF-8"];
    if has_en_us {
        locales.push("en_US.UTF-8");
    }

    let cases: &[&[&str]] = &[
        &["-aE", "[0-9]+", mixed_s],
        &["-aEo", "[0-9]+", mixed_s],
        &["-aE", "[^0-9]+", mixed_s],
        &["-aE", "[a-z]+", mixed_s],
        &["-aEo", "[a-z]+", mixed_s],
        &["-aE", "[^a-z ]+", mixed_s],
        &["-aE", "[a-z]+_[0-9]+", mixed_s],
        &["-aEo", "[[:digit:]]+", mixed_s],
        &["-aEo", "[[:xdigit:]]+", mixed_s],
        &["-aEo", "x.[[:xdigit:]]", mixed_s],
        &["-aEo", "[[:space:]]+", mixed_s],
        &["-aEo", "[[:alpha:]]+", mixed_s],
        &["-aEo", "[[:alnum:]]+", mixed_s],
        &["-ao", r"\w\+", mixed_s],
        &["-aEo", r"\w+", mixed_s],
        &["-aEo", r"\W+", mixed_s],
        &["-aEo", r"\s+", mixed_s],
        &["-aEo", r"\S+", mixed_s],
        &["-ao", r"\bfoo\b", mixed_s],
        &["-aEo", r"\bfoo\b", mixed_s],
        &["-aEo", r"\bcafé\b", mixed_s],
        &["-aEo", r"\Bbar\B", mixed_s],
        &["-ao", r"\<foo\>", mixed_s],
        &["-aE", r"\`plain", mixed_s],
        &["-aE", r"aaaa\'", mixed_s],
        &["-zE", r"\`café", nul_s],
        &["-zE", r"line2\'", nul_s],
        &["-aEow", "foo!", mixed_s],
        &["-aEow", "café!", mixed_s],
        &["-aEo", "[0-9]{2,3}", mixed_s],
        &["-ao", r"a\{2\}", mixed_s],
        &["-aEo", "a|ab|abc", mixed_s],
        &["-ao", "-e", "a", "-e", "ab", mixed_s],
        &["-aEo", "a*", mixed_s],
        &["-ao", "^", mixed_s],
        &["-ao", "$", nonl_s],
        &["-ao", "", mixed_s],
        &["-aEo", "[^é]*", mixed_s],
        &["-aEi", "[a-z]+", mixed_s],
        &["-aEio", "[a-z]+", mixed_s],
        &["-aEio", "[ik]+", mixed_s],
        &["-aEio", "[is]+", mixed_s],
        &["-aEio", "café", mixed_s],
        &["-aFio", "café", mixed_s],
        &["-aEio", "İ", mixed_s],
        &["-aEio", "ı", mixed_s],
        &["-aEio", "ſ", mixed_s],
        &["-aEio", "K", mixed_s],
        &["-a", "*abc", mixed_s],
        &["-a", "^*abc", mixed_s],
        &["-a", r"\(*abc\)", mixed_s],
        &["-a", "**abc", mixed_s],
        &["-a", r"\(\)abc", mixed_s],
        &["-aE", "()abc", mixed_s],
        &["-aE", "(^|$)ab", mixed_s],
        &["-a", r"\(a\)\1", mixed_s],
        &["-aE", r"(a)\1", mixed_s],
        &["-aEo", r"(a)\1", mixed_s],
        &["-aE", "[ -~]+", mixed_s],
        &["-aE", "[!-~]+", mixed_s],
    ];

    for &lc in &locales {
        for &args in cases {
            if lc == "C" && args.iter().any(|a| !a.is_ascii()) {
                continue;
            }
            assert_same(
                &run_prog_lc(&lay.grep, None, &lay.path, lc, true, args),
                &run_prog_lc(&lay.sys, None, &lay.path, lc, false, args),
                false,
                &format!("forced zrg {lc} {args:?}"),
            );
        }
    }

    // BRE/ERE backreferences (`\(ab\)\1`, `(ab)\1`) accelerate natively, while unbound `\1` and `{[` delegate.
    for ok_backref in
        [&[r"\(ab\)\1", mixed_s][..], &["-E", r"(ab)\1", mixed_s][..]]
    {
        let got = run_prog_lc(
            &lay.grep, None, &lay.path, "C.UTF-8", true, ok_backref,
        );
        let exp = run_prog_lc(
            &lay.sys, None, &lay.path, "C.UTF-8", false, ok_backref,
        );
        assert_eq!(
            (got.status.code(), &got.stdout),
            (exp.status.code(), &exp.stdout)
        );
    }
    let br_backref = run_prog_lc(
        &lay.grep,
        None,
        &lay.path,
        "C.UTF-8",
        true,
        &[r"\1", mixed_s],
    );
    assert_eq!(br_backref.status.code(), Some(99));
    assert!(
        String::from_utf8_lossy(&br_backref.stderr).contains("(bre_complex"),
        "stderr={}",
        String::from_utf8_lossy(&br_backref.stderr)
    );
    for ere_del in
        [&["-E", "{[^a]", mixed_s][..], &["-E", "a{[1]}", mixed_s][..]]
    {
        let res =
            run_prog_lc(&lay.grep, None, &lay.path, "C.UTF-8", true, ere_del);
        assert_eq!(res.status.code(), Some(99), "{ere_del:?}");
    }
    // Invalid regex syntax delegates cleanly to real `grep` with exit status 2.
    for bad in
        [&["-E", "[z-a]", mixed_s][..], &["-E", r"(unclosed\w+", mixed_s][..]]
    {
        let got =
            run_prog_lc(&lay.grep, None, &lay.path, "C.UTF-8", false, bad);
        let exp =
            run_prog_lc(&lay.sys, None, &lay.path, "C.UTF-8", false, bad);
        assert_eq!(got.status.code(), Some(2), "{bad:?}");
        assert_eq!(got.status.code(), exp.status.code(), "{bad:?}");
    }
    if has_en_us {
        let got = run_prog_lc(
            &lay.grep,
            None,
            &lay.path,
            "en_US.UTF-8",
            false,
            &["-E", "[A-z]", mixed_s],
        );
        let exp = run_prog_lc(
            &lay.sys,
            None,
            &lay.path,
            "en_US.UTF-8",
            false,
            &["-E", "[A-z]", mixed_s],
        );
        assert_eq!(got.status.code(), exp.status.code());
    }

    // POSIX bracket `--include` / `--exclude` globs + zero-handoff in-process small-file path:
    let glob_dir = dir.path().join("glob_inc");
    write_tree(
        &glob_dir,
        &[
            ("foo.c", "needle_one\nother\n"),
            ("bar.h", "NEEDLE_ONE\n"),
            ("skip.1.c", "needle_one\n"),
            ("ignore.rs", "needle_one\n"),
        ],
    );
    let glob_s = glob_dir.to_str().unwrap();
    for inc_args in [
        &[
            "-rn",
            "--include=*.[ch]",
            "--exclude=*.[0-9].c",
            "needle_one",
            glob_s,
        ][..],
        &["-rni", "--include=*.[[:alpha:]]", "needle_one", glob_s],
    ] {
        let mut got =
            run_prog_lc(&lay.grep, None, &lay.path, "C.UTF-8", true, inc_args);
        let mut exp =
            run_prog_lc(&lay.sys, None, &lay.path, "C.UTF-8", false, inc_args);
        let sort_lines = |b: &mut Vec<u8>| {
            let mut ls: Vec<Vec<u8>> = b
                .split(|&c| c == b'\n')
                .filter(|l| !l.is_empty())
                .map(|l| l.to_vec())
                .collect();
            ls.sort();
            *b = ls.join(&b'\n');
        };
        sort_lines(&mut got.stdout);
        sort_lines(&mut exp.stdout);
        assert_eq!(
            (got.status.code(), &got.stdout),
            (exp.status.code(), &exp.stdout),
            "{inc_args:?}"
        );
    }

    // Verify small files NEVER hand off to `/usr/bin/grep` even when telemetry is OFF (`ZRG_REAL_GREP=/bin/false`):
    let f_c = glob_dir.join("foo.c");
    let f_h = glob_dir.join("bar.h");
    for inproc_args in [
        &["-n", "needle_one", f_c.to_str().unwrap()][..],
        &["-inb", "needle_one", f_c.to_str().unwrap(), f_h.to_str().unwrap()],
        &["-c", "needle_one", f_c.to_str().unwrap(), f_h.to_str().unwrap()],
        &[
            "-lZ",
            "-i",
            "needle_one",
            f_c.to_str().unwrap(),
            f_h.to_str().unwrap(),
        ],
        &["-vx", "other", f_c.to_str().unwrap()],
    ] {
        let got = Command::new(&lay.grep)
            .env("PATH", &lay.path)
            .env("ZRG_REAL_GREP", "/bin/false")
            .env("ZRG_TELEMETRY", "0")
            .env("LC_ALL", "C.UTF-8")
            .args(inproc_args)
            .output()
            .unwrap();
        let exp = run_prog_lc(
            &lay.sys,
            None,
            &lay.path,
            "C.UTF-8",
            false,
            inproc_args,
        );
        assert_eq!(
            (got.status.code(), &got.stdout),
            (exp.status.code(), &exp.stdout),
            "{inproc_args:?}"
        );
    }
}

/// Wave 2 zero-handoff parity: GNU ERE/BRE extensions (`*?`/`+?`, trailing `{`,
/// unmatched `)`, `[&&]`/`[--9]`, `{256}`, BRE `\]`/`\}`/`\-`), `--null-data`
/// summary/PCRE2 combinations, `grep -f -` (native + lossless fallback), and
/// piped-stdin + alternation in-process fast paths.
#[test]
fn shim_wave2_zero_handoff_ere_null_data_stdin_pat_and_inproc() {
    if !system_grep_is_gnu() {
        return;
    }
    let dir = Dir::new("shim_wave2_zero_handoff");
    let Some(lay) = layout(&dir) else { return };

    fs::write(
        dir.path().join("code.txt"),
        "fn alpha() {\nfoo mid1 bar mid2 bar end\nababab\na)b\n(a))b\na & b ~ c - d 5\n\
         item] item} item- -item\n"
            .to_owned()
            + &"x".repeat(260)
            + "\n",
    )
    .unwrap();
    fs::write(dir.path().join("zhit.bin"), b"alpha\0beta\0alpha two\0")
        .unwrap();
    fs::write(dir.path().join("zmiss.bin"), b"gamma\0delta\0").unwrap();

    // 1. GNU ERE/BRE extensions run 100% natively (`ZRG_FORCE_SHIM_ZRG=1`, `ZRG_REAL_GREP=/bin/false`).
    let regex_cases: &[&[&str]] = &[
        &["-E", "foo.*?bar", "code.txt"],
        &["-Eo", "foo.*?bar", "code.txt"],
        &["-Eo", "a+?b", "code.txt"],
        &["-Eo", "(ab){2}?", "code.txt"],
        &["-E", r"fn alpha\(\) \{", "code.txt"],
        &["-E", "alpha\\(\\) {", "code.txt"],
        &["-E", "[[:alpha:]]\\(\\) {", "code.txt"],
        &["-E", "a)b", "code.txt"],
        &["-E", "(a))b", "code.txt"],
        &["-E", "[&&]", "code.txt"],
        &["-E", "[~~]", "code.txt"],
        &["-E", "[--9]", "code.txt"],
        &["-E", "[---]", "code.txt"],
        &["-E", "x{256}", "code.txt"],
        &["-E", r"\-item", "code.txt"],
        &[r"item\]", "code.txt"],
        &[r"item\}", "code.txt"],
        &[r"\-item", "code.txt"],
    ];
    for lc in ["C", "C.UTF-8"] {
        for &args in regex_cases {
            let got = Command::new(&lay.grep)
                .current_dir(dir.path())
                .env("PATH", &lay.path)
                .env("LC_ALL", lc)
                .env("ZRG_TELEMETRY", "0")
                .env("ZRG_FORCE_SHIM_ZRG", "1")
                .env("ZRG_REAL_GREP", "/bin/false")
                .args(args)
                .output()
                .unwrap();
            let exp = run_prog_lc(
                &lay.sys,
                Some(dir.path()),
                &lay.path,
                lc,
                false,
                args,
            );
            assert_same(&got, &exp, false, &format!("lc={lc} {args:?}"));
            assert_eq!(
                got.stderr.is_empty(),
                exp.stderr.is_empty(),
                "stderr warning parity lc={lc} {args:?}: got={:?} exp={:?}",
                String::from_utf8_lossy(&got.stderr),
                String::from_utf8_lossy(&exp.stderr),
            );
        }
        for warn_args in [
            &["-E", r"item\-", "code.txt"][..],
            &[r"item\-", "code.txt"][..],
            &["-E", "-e", r"\-item", "code.txt"][..],
        ] {
            let got = run_prog_lc(
                &lay.grep,
                Some(dir.path()),
                &lay.path,
                lc,
                false,
                warn_args,
            );
            let exp = run_prog_lc(
                &lay.sys,
                Some(dir.path()),
                &lay.path,
                lc,
                false,
                warn_args,
            );
            assert_same(&got, &exp, false, &format!("lc={lc} {warn_args:?}"));
            assert_eq!(
                got.stderr.is_empty(),
                exp.stderr.is_empty(),
                "stray-backslash stderr parity lc={lc} {warn_args:?}",
            );
        }
    }

    // 2. `--null-data` (`-z`) with `-c`, `-l`, `-L`, `-Z`, and `-P` runs natively (`ZRG_FORCE_SHIM_ZRG=1`).
    #[cfg_attr(not(feature = "pcre2"), allow(unused_mut))]
    let mut z_cases: Vec<&[&str]> = vec![
        &["-zc", "alpha", "zhit.bin", "zmiss.bin"],
        &["-zZc", "alpha", "zhit.bin", "zmiss.bin"],
        &["-zl", "alpha", "zhit.bin", "zmiss.bin"],
        &["-zZl", "alpha", "zhit.bin", "zmiss.bin"],
        &["-zL", "alpha", "zhit.bin", "zmiss.bin"],
        &["-zZL", "alpha", "zhit.bin", "zmiss.bin"],
    ];
    #[cfg(feature = "pcre2")]
    if Command::new(&lay.sys)
        .args(["-P", "a"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|o| o.status.code() != Some(2))
    {
        z_cases.push(&["-zP", "alpha(?= +two)", "zhit.bin", "zmiss.bin"]);
        z_cases.push(&["-zPc", "alpha(?= +two)", "zhit.bin", "zmiss.bin"]);
    }
    for args in z_cases {
        let got = run_prog_lc(
            &lay.grep,
            Some(dir.path()),
            &lay.path,
            "C.UTF-8",
            true,
            args,
        );
        let exp = run_prog_lc(
            &lay.sys,
            Some(dir.path()),
            &lay.path,
            "C.UTF-8",
            false,
            args,
        );
        assert_same(&got, &exp, false, &format!("null-data {args:?}"));
    }

    // 3. `grep -f -` native execution AND lossless stdin-forwarding when pattern stream delegates.
    let run_stdin_pat =
        |prog: &Path, force: bool, args: &[&str], pat_in: &[u8]| {
            let mut cmd = Command::new(prog);
            cmd.current_dir(dir.path())
                .env("PATH", &lay.path)
                .env("LC_ALL", "C.UTF-8")
                .env("ZRG_TELEMETRY", "0")
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if force {
                cmd.env("ZRG_FORCE_SHIM_ZRG", "1");
                cmd.env("ZRG_REAL_GREP", "/bin/false");
            }
            let mut ch = cmd.spawn().unwrap();
            ch.stdin.take().unwrap().write_all(pat_in).unwrap();
            ch.wait_with_output().unwrap()
        };
    for (args, pat_in, native) in [
        (&["-f", "-", "code.txt"][..], &b"fn alpha\na)b\n"[..], true),
        (&["-f", "-", "code.txt"][..], &b""[..], true),
        (
            &["-e", "ababab", "-f", "-", "-e", "zzz_none", "code.txt"][..],
            &b"fn alpha\n"[..],
            true,
        ),
        // Backreference in `-f -` is also native; invalid `[z-a]` delegates without losing consumed stdin!
        (&["-f", "-", "code.txt"][..], &b"\\(ab\\)\\1\n"[..], true),
        (&["-f", "-", "code.txt"][..], &b"[z-a]\n"[..], false),
    ] {
        let got = run_stdin_pat(&lay.grep, native, args, pat_in);
        let exp = run_stdin_pat(&lay.sys, false, args, pat_in);
        assert_eq!(
            got.status.code(),
            exp.status.code(),
            "{args:?} {pat_in:?}"
        );
        if exp.status.code() != Some(2) {
            assert_same(&got, &exp, false, &format!("f-stdin {args:?}"));
        } else {
            assert!(!got.stderr.is_empty());
        }
    }

    // 4. Piped-stdin inproc (`<= 256 KiB` runs without `zrg`, `> 256 KiB` forwards seamlessly to `zrg`) + ERE/BRE alternations.
    for (args, input) in [
        (&["-E", "^fn alpha|a\\)b$"][..], &b"fn alpha() {\nnope\na)b\n"[..]),
        (&[r"^fn alpha\|a)b$"][..], &b"fn alpha() {\nnope\na)b\n"[..]),
    ] {
        let mut ch = Command::new(&lay.grep)
            .env("PATH", lay.sys.parent().unwrap())
            .env("ZRG_REAL_GREP", "/bin/false")
            .env("ZRG_TELEMETRY", "0")
            .env("LC_ALL", "C.UTF-8")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        ch.stdin.take().unwrap().write_all(input).unwrap();
        let got = ch.wait_with_output().unwrap();

        let mut sch = Command::new(&lay.sys)
            .env("LC_ALL", "C.UTF-8")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        sch.stdin.take().unwrap().write_all(input).unwrap();
        let exp = sch.wait_with_output().unwrap();
        assert_eq!(
            (got.status.code(), got.stdout),
            (exp.status.code(), exp.stdout)
        );
    }

    // Large piped stdin (`> 256 KiB`) starts in `try_run_inproc` (`StdinMode::Piped`) and seamlessly
    // forwards the 256 KiB prefix + remainder to `zrg` (`ZRG_FORCE_SHIM_ZRG=1`, `ZRG_REAL_GREP=/bin/false`).
    let mut big_pipe = Vec::with_capacity(400_000);
    big_pipe.extend_from_slice(b"early_hit_alpha\n");
    big_pipe.extend_from_slice(&b"padding_line_0123456789\n".repeat(15_000));
    big_pipe.extend_from_slice(b"late_hit_omega\n");
    let run_big_pipe = |prog: &Path, force: bool| {
        let mut cmd = Command::new(prog);
        cmd.env("PATH", &lay.path)
            .env("LC_ALL", "C.UTF-8")
            .env("ZRG_TELEMETRY", "0")
            .args(["-n", "-E", "early_hit_alpha|late_hit_omega"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if force {
            cmd.env("ZRG_FORCE_SHIM_ZRG", "1");
            cmd.env("ZRG_REAL_GREP", "/bin/false");
        }
        let mut ch = cmd.spawn().unwrap();
        let data = big_pipe.clone();
        let mut cin = ch.stdin.take().unwrap();
        let writer = std::thread::spawn(move || cin.write_all(&data));
        let out = ch.wait_with_output().unwrap();
        writer.join().unwrap().unwrap();
        out
    };
    assert_same(
        &run_big_pipe(&lay.grep, true),
        &run_big_pipe(&lay.sys, false),
        false,
        "big piped stdin ForwardStdin handoff",
    );
}

#[test]
fn round1_bracket_collating_and_inproc_word_recursive_parity() {
    if !system_grep_is_gnu() {
        return;
    }
    let dir = Dir::new("shim_round1_parity");
    let Some(lay) = layout(&dir) else { return };

    let f1 = dir.path().join("f1.txt");
    let f2 = dir.path().join("f2.txt");
    fs::write(
        &f1,
        "foobar foo\n-foo-\nfoo_bar\nbar\na.b_c-d\na:b/c\na=b+c\ncafé\n",
    )
    .unwrap();
    fs::write(&f2, "only_f2 foo\n::\n").unwrap();

    // 1. Outer `[._-]`, `[:/]`, `[::]`, `[=+-]`, `[.a.]`, `[=a=]` and inner `[[.a.]]`, `[[.a.]-[.c.]]`, C-locale `[[=a=]]`
    // accelerate natively (`ZRG_REAL_GREP=/bin/false`) with exact GNU grep parity!
    let native_pats = [
        ("C.UTF-8", "-E", "[._-]+"),
        ("C.UTF-8", "-E", "[:/]+"),
        ("C.UTF-8", "-E", "[::]+"),
        ("C.UTF-8", "-E", "[=+-]+"),
        ("C.UTF-8", "-E", "[.a.]"),
        ("C.UTF-8", "-E", "[=a=]"),
        ("C.UTF-8", "-E", "[[.a.]]"),
        ("C.UTF-8", "-E", "[[.a.]-[.c.]]"),
        ("C", "-E", "[[=a=]]"),
        ("C.UTF-8", "-G", "[._-]"),
    ];
    for (loc, fl, pat) in native_pats {
        let got = Command::new(&lay.grep)
            .current_dir(dir.path())
            .env("PATH", &lay.path)
            .env("ZRG_REAL_GREP", "/bin/false")
            .env("ZRG_TELEMETRY", "0")
            .env("LC_ALL", loc)
            .args([fl, pat, "f1.txt", "f2.txt"])
            .output()
            .unwrap();
        let exp = Command::new(&lay.sys)
            .current_dir(dir.path())
            .env("LC_ALL", loc)
            .args([fl, pat, "f1.txt", "f2.txt"])
            .output()
            .unwrap();
        assert_eq!(got.status.code(), exp.status.code(), "{loc} {fl} {pat}");
        assert_eq!(got.stdout, exp.stdout, "stdout {loc} {fl} {pat}");
    }

    // Invalid outer `[:a:]` and `[:a:b:]` still exit 2 cleanly via GNU grep diagnostic parity:
    for bad in ["[:a:]", "[:a:b:]"] {
        let got = Command::new(&lay.grep)
            .current_dir(dir.path())
            .env("PATH", &lay.path)
            .env("ZRG_TELEMETRY", "0")
            .env("LC_ALL", "C.UTF-8")
            .args(["-E", bad, "f1.txt"])
            .output()
            .unwrap();
        let exp = Command::new(&lay.sys)
            .current_dir(dir.path())
            .env("LC_ALL", "C.UTF-8")
            .args(["-E", bad, "f1.txt"])
            .output()
            .unwrap();
        assert_eq!(got.status.code(), Some(2));
        assert_eq!(got.status.code(), exp.status.code());
    }

    // 2. `inproc` `-w` (`foobar foo`, `-foo-`, `^foo`, `bar$`) and `-rn` on 1 and 2 regular files
    // succeed even when `zrg` is broken, and non-ASCII UTF-8 `-w` falls back cleanly to working `zrg`!
    let broken_dir = dir.path().join("broken_zrg");
    fs::create_dir_all(&broken_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::os::unix::fs::symlink(&lay.grep, broken_dir.join("grep"))
            .unwrap();
        let fake = broken_dir.join("zrg");
        fs::write(&fake, "#!/bin/sh\nexit 88\n").unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let ascii_f = dir.path().join("ascii_only.txt");
    fs::write(&ascii_f, "foobar foo\n-foo-\nfoo_bar\nfoo\nbar\n").unwrap();

    for args in [
        &["-w", "foo", "ascii_only.txt"][..],
        &["-wi", "FOO", "ascii_only.txt"][..],
        &["-w", "^foo", "ascii_only.txt"][..],
        &["-w", "foo$", "ascii_only.txt"][..],
        &["-rn", "foo", "ascii_only.txt"][..],
        &["-rn", "foo", "ascii_only.txt", "f2.txt"][..],
    ] {
        let got = Command::new(broken_dir.join("grep"))
            .current_dir(dir.path())
            .env("PATH", lay.sys.parent().unwrap())
            .env("ZRG_REAL_GREP", "/bin/false")
            .env("ZRG_TELEMETRY", "0")
            .env("LC_ALL", "C.UTF-8")
            .args(args)
            .output()
            .unwrap();
        let exp = Command::new(&lay.sys)
            .current_dir(dir.path())
            .env("LC_ALL", "C.UTF-8")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(got.status.code(), exp.status.code(), "inproc {args:?}");
        assert_eq!(got.stdout, exp.stdout, "inproc stdout {args:?}");
    }

    // Non-ASCII UTF-8 input with `-w` (`café` vs `caf`) falls back cleanly to `zrg` for Unicode word boundaries:
    let utf8_got = Command::new(&lay.grep)
        .current_dir(dir.path())
        .env("PATH", &lay.path)
        .env("ZRG_REAL_GREP", "/bin/false")
        .env("ZRG_TELEMETRY", "0")
        .env("LC_ALL", "C.UTF-8")
        .args(["-w", "caf", "f1.txt"])
        .output()
        .unwrap();
    let utf8_exp = Command::new(&lay.sys)
        .current_dir(dir.path())
        .env("LC_ALL", "C.UTF-8")
        .args(["-w", "caf", "f1.txt"])
        .output()
        .unwrap();
    assert_eq!(utf8_got.status.code(), utf8_exp.status.code());
    assert_eq!(utf8_got.stdout, utf8_exp.stdout);

    // Round 2: prove in-process execution (with broken `zrg` exiting 88 and `ZRG_REAL_GREP=/bin/false`!) for:
    // 1) `-i` with `i`/`s`/`k` on ASCII inputs (`version`, `status`, `disk`),
    // 2) empty-line anchor `^$` (`-v '^$'`, `-Ev '^#|^$'`),
    // 3) BRE/ERE regexes (`^[a-z_]+=.*`, `[0-9]+`, `\s+`, `-w`, `-x`) on GNU libc.
    fs::write(
        dir.path().join("r2_ascii.txt"),
        "Version = 1.2.3\n\n# comment\nSTATUS = ok\ndisk_kib = 512\n",
    )
    .unwrap();

    for args in [
        &["-i", "version", "r2_ascii.txt"][..],
        &["-in", "status", "r2_ascii.txt"],
        &["-iw", "disk_kib", "r2_ascii.txt"],
        &["-v", "^$", "r2_ascii.txt"],
        &["-Ev", "^#|^$", "r2_ascii.txt"],
        #[cfg(target_env = "gnu")]
        &[
            "-En",
            r"^[A-Za-z_]+[[:space:]]*=[[:space:]]*[0-9.]+$",
            "r2_ascii.txt",
        ],
        #[cfg(target_env = "gnu")]
        &["-Ew", r"[a-z_]+", "r2_ascii.txt"],
        #[cfg(target_env = "gnu")]
        &["-Ex", r"STATUS = [a-z]+", "r2_ascii.txt"],
        #[cfg(target_env = "gnu")]
        &["-G", r"^[A-Za-z_]\+\s*=", "r2_ascii.txt"],
    ] {
        let got = Command::new(broken_dir.join("grep"))
            .current_dir(dir.path())
            .env("PATH", &broken_dir)
            .env("ZRG_REAL_GREP", "/bin/false")
            .env("ZRG_TELEMETRY", "0")
            .env("LC_ALL", "C.UTF-8")
            .args(args)
            .output()
            .unwrap();
        let exp = Command::new(&lay.sys)
            .current_dir(dir.path())
            .env("LC_ALL", "C.UTF-8")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            got.status.code(),
            exp.status.code(),
            "solo inproc {args:?}"
        );
        assert_eq!(got.stdout, exp.stdout, "solo inproc stdout {args:?}");
    }

    // Non-ASCII long-s / Kelvin (`ſ`, `K`) under `-i` and embedded NUL under `-a` fall back to `zrg` cleanly:
    fs::write(dir.path().join("r2_unicode.txt"), "maſs\nKelvin\nplain\n")
        .unwrap();
    fs::write(dir.path().join("r2_nul.bin"), b"a\0b\nacb\n").unwrap();
    for args in [
        &["-i", "mass", "r2_unicode.txt"][..],
        &["-i", "kelvin", "r2_unicode.txt"],
        &["-Ea", "a.*b", "r2_nul.bin"],
    ] {
        let got = Command::new(&lay.grep)
            .current_dir(dir.path())
            .env("PATH", &lay.path)
            .env("ZRG_REAL_GREP", "/bin/false")
            .env("ZRG_TELEMETRY", "0")
            .env("LC_ALL", "C.UTF-8")
            .args(args)
            .output()
            .unwrap();
        let exp = Command::new(&lay.sys)
            .current_dir(dir.path())
            .env("LC_ALL", "C.UTF-8")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            got.status.code(),
            exp.status.code(),
            "fallback zrg {args:?}"
        );
        assert_eq!(got.stdout, exp.stdout, "fallback zrg stdout {args:?}");
    }

    // Round 3: `-s` / `-qsi` with missing operands (such as `/etc/profile.d` `grepconf.sh -c` ->
    // `grep -qsi "^COLOR.*none" /etc/GREP_COLORS`) executes in-process with exact exit codes,
    // while invalid regexes under `-s` still report a diagnostic on stderr.
    for args in [
        &["-qsi", "^COLOR.*none", "missing_grep_colors"][..],
        &["-s", "^PRELINKING=", "missing_prelink"],
        &["-sc", "status", "missing_prelink"],
        &["-sl", "status", "missing_prelink"],
        &["-qsi", "status", "missing_prelink", "r2_ascii.txt"],
        &["-qsi", "zzz_none", "missing_prelink", "r2_ascii.txt"],
        &["-si", "status", "missing_prelink", "r2_ascii.txt"],
    ] {
        let got = Command::new(broken_dir.join("grep"))
            .current_dir(dir.path())
            .env("PATH", &broken_dir)
            .env("ZRG_REAL_GREP", "/bin/false")
            .env("ZRG_TELEMETRY", "0")
            .env("LC_ALL", "C.UTF-8")
            .args(args)
            .output()
            .unwrap();
        let exp = Command::new(&lay.sys)
            .current_dir(dir.path())
            .env("LC_ALL", "C.UTF-8")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            got.status.code(),
            exp.status.code(),
            "silent missing {args:?}"
        );
        assert_eq!(got.stdout, exp.stdout, "silent missing stdout {args:?}");
        assert!(
            got.stderr.is_empty(),
            "silent missing stderr {args:?}: {:?}",
            got.stderr
        );
    }

    let bad_s = Command::new(&lay.grep)
        .current_dir(dir.path())
        .env("PATH", &lay.path)
        .env("ZRG_TELEMETRY", "0")
        .env("LC_ALL", "C.UTF-8")
        .args(["-s", "[unclosed", "missing_prelink"])
        .output()
        .unwrap();
    assert_eq!(bad_s.status.code(), Some(2));
    assert!(
        !bad_s.stderr.is_empty(),
        "invalid regex under -s must still emit stderr"
    );

    // 1-byte and 2-byte literal needles in `contains_subslice_word` / `contains_subslice_icase_word`
    // (including 1-byte files without trailing newline):
    fs::write(dir.path().join("one_char.txt"), b"x").unwrap();
    fs::write(dir.path().join("short_words.txt"), b"ax x X ab a_b\n").unwrap();
    for args in [
        &["x", "one_char.txt"][..],
        &["-i", "X", "one_char.txt"],
        &["-w", "x", "one_char.txt"],
        &["-iw", "X", "one_char.txt"],
        &["x", "short_words.txt"],
        &["-w", "x", "short_words.txt"],
        &["-iw", "x", "short_words.txt"],
        &["ab", "short_words.txt"],
        &["-iw", "AB", "short_words.txt"],
    ] {
        let got = Command::new(broken_dir.join("grep"))
            .current_dir(dir.path())
            .env("PATH", &broken_dir)
            .env("ZRG_REAL_GREP", "/bin/false")
            .env("ZRG_TELEMETRY", "0")
            .env("LC_ALL", "C.UTF-8")
            .args(args)
            .output()
            .unwrap();
        let exp = Command::new(&lay.sys)
            .current_dir(dir.path())
            .env("LC_ALL", "C.UTF-8")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            got.status.code(),
            exp.status.code(),
            "1-2 char needle {args:?}"
        );
        assert_eq!(got.stdout, exp.stdout, "1-2 char needle stdout {args:?}");
    }

    // Wide GNU bounded intervals (`{0,1500}`, `{0,32767}`) accelerate linearly through `zrg`
    // without calling quadratic `libc::regcomp` or handing off to `/usr/bin/grep`:
    #[cfg(target_env = "gnu")]
    {
        fs::write(
            dir.path().join("wide_iv.txt"),
            b"prefix Karnataka, India hello world\nplain line\n",
        )
        .unwrap();
        let t0 = std::time::Instant::now();
        let wide_o = Command::new(broken_dir.join("grep"))
            .current_dir(dir.path())
            .env("PATH", &broken_dir)
            .env("ZRG_REAL_GREP", "/bin/false")
            .env("ZRG_TELEMETRY", "0")
            .env("LC_ALL", "C.UTF-8")
            .args([
                "-o",
                r"Karnataka, India.\{0,1500\}\|Maharashtra, India.\{0,1500\}",
                "wide_iv.txt",
            ])
            .output()
            .unwrap();
        assert_eq!(wide_o.status.code(), Some(0));
        assert_eq!(wide_o.stdout, b"Karnataka, India hello world\n");
        let wide_32k = Command::new(broken_dir.join("grep"))
            .current_dir(dir.path())
            .env("PATH", &broken_dir)
            .env("ZRG_REAL_GREP", "/bin/false")
            .env("ZRG_TELEMETRY", "0")
            .env("LC_ALL", "C.UTF-8")
            .args([r"x\{0,32767\}", "one_char.txt"])
            .output()
            .unwrap();
        assert_eq!(wide_32k.status.code(), Some(0));
        assert_eq!(wide_32k.stdout, b"x\n");
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(3),
            "wide interval should run in linear time via zrg, took {:?}",
            t0.elapsed()
        );
    }

    // Non-nullable PCRE2 `-Po` lookbehind/`\K`/(?:...) and BRE/ERE `-w` alternations/optionals
    // execute natively (`ZRG_REAL_GREP=/bin/false`) with exact GNU grep parity:
    fs::write(
        dir.path().join("pcre_word.txt"),
        "id = 42, colour = red, color = blue, url = https://example.com/path foo bar axx\n",
    )
    .unwrap();
    #[cfg(feature = "pcre2")]
    for po_args in [
        &["-Po", r"(?<=id = )\d+", "pcre_word.txt"][..],
        &["-Po", r"id = \K\d+", "pcre_word.txt"],
        &["-Po", r"(?:foo|bar)", "pcre_word.txt"],
        &["-Po", r"https?://[^ ]+", "pcre_word.txt"],
    ] {
        let got = Command::new(&lay.grep)
            .current_dir(dir.path())
            .env("PATH", &lay.path)
            .env("ZRG_REAL_GREP", "/bin/false")
            .env("ZRG_TELEMETRY", "0")
            .env("LC_ALL", "C.UTF-8")
            .args(po_args)
            .output()
            .unwrap();
        let exp = Command::new(&lay.sys)
            .current_dir(dir.path())
            .env("LC_ALL", "C.UTF-8")
            .args(po_args)
            .output()
            .unwrap();
        assert_eq!(
            got.status.code(),
            exp.status.code(),
            "po status {po_args:?}"
        );
        assert_eq!(got.stdout, exp.stdout, "po stdout {po_args:?}");
    }
    for w_args in [
        &["-w", r"foo\|bar", "pcre_word.txt"][..],
        &["-Ew", r"colou?r", "pcre_word.txt"],
        &["-w", r"colou\?r", "pcre_word.txt"],
        &["-w", r"a.\{0,3\}", "pcre_word.txt"],
    ] {
        let got = Command::new(&lay.grep)
            .current_dir(dir.path())
            .env("PATH", &lay.path)
            .env("ZRG_REAL_GREP", "/bin/false")
            .env("ZRG_TELEMETRY", "0")
            .env("LC_ALL", "C.UTF-8")
            .args(w_args)
            .output()
            .unwrap();
        let exp = Command::new(&lay.sys)
            .current_dir(dir.path())
            .env("LC_ALL", "C.UTF-8")
            .args(w_args)
            .output()
            .unwrap();
        assert_eq!(
            got.status.code(),
            exp.status.code(),
            "word status {w_args:?}"
        );
        assert_eq!(got.stdout, exp.stdout, "word stdout {w_args:?}");
    }
}
