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
    child.stdin.take().unwrap().write_all(input).unwrap();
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
            false,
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
        ("grep", &["-r", "-n", "keep", root], true, false),
        ("grep", &["-r", "-l", "keep", root], true, false),
        ("grep", &["-r", "-L", "keep", root], true, false),
        ("grep", &["-r", "-c", "keep", root], true, false),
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
            false,
        ),
        ("grep", &["-a", "keep", &bin], false, false),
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
    let check = |args: &[&str]| {
        let run = |prog: &Path, force: bool| {
            run_prog_lc(prog, Some(&tree), &lay.path, "C", force, args)
        };
        let (got, exp) = (run(&lay.grep, true), run(&lay.sys, false));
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
        let skipped = check(&a);
        assert_eq!(
            (skipped.status.code(), skipped.stderr.len()),
            (Some(0), 0)
        );
        let b = [&["-R", "--include=*.md", "needle"][..], roots].concat();
        check(&b);
        let c = [&["-R", "--exclude=gone*", "needle"][..], roots].concat();
        check(&c);
    }
    // A link named on the command line is opened before the rules apply.
    check(&["-r", "--include=*.md", "needle", "links/gone.txt"]);

    for mode in ["-rI", "-rIn", "-rIc", "-rIl", "-rIo", "-rIh"] {
        check(&[mode, "needle", "late"]);
    }
    for pat in [".*", ".", "foo", "x*", "-*"] {
        check(&["-w", "-x", "-o", "-n", pat, "words.txt"]);
    }
    for pat in ["{[^a]", "a{[1]}", "a{[^b]", "({[1])"] {
        check(&["-E", "-n", pat, "words.txt"]);
    }
    check(&["-E", "-w", "-n", "{x", "words.txt"]);

    #[cfg(unix)]
    if unsafe { libc::geteuid() } != 0 {
        use std::os::unix::fs::PermissionsExt;
        let pg = tree.join("pgdata");
        std::fs::create_dir_all(&pg).unwrap();
        std::fs::write(pg.join("secret.txt"), "needle\n").unwrap();
        std::fs::set_permissions(&pg, std::fs::Permissions::from_mode(0o000))
            .unwrap();
        let ex = check(&["-rn", "--exclude-dir=pgdata", "needle", "."]);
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
    let check = |args: &[&str]| {
        let run = |prog: &Path, force: bool| {
            let cwd = Some(dir.path());
            run_prog_lc(prog, cwd, &lay.path, "C.UTF-8", force, args)
        };
        let (got, exp) = (run(&lay.grep, true), run(&lay.sys, false));
        let ctx = format!("{args:?}");
        assert_same(&got, &exp, false, &ctx);
        assert_eq!(got.stderr.is_empty(), exp.stderr.is_empty(), "{ctx}");
        got.status.code()
    };

    assert_eq!(check(&["-rqc", "-m2", "foo", "a", "missing"]), Some(2));
    assert_eq!(check(&["-q", "-m2", "foo", "a", "missing"]), Some(2));
    assert_eq!(check(&["-rq", "-m1", "foo", "a", "missing"]), Some(0));

    #[cfg(feature = "pcre2")]
    assert_eq!(check(&["-n", "-P", "-w", ")([[:space:]]", "p"]), Some(0));

    fs::create_dir(dir.path().join("u")).unwrap();
    for body in [
        &b"foo\n\xff\nx"[..],
        b"\xff\nx",
        b"q\nfoo\n\xff\nx",
        b"q\n\xff\nfoo\nx",
        b"foo\n\xff\nx\n",
    ] {
        fs::write(dir.path().join("u/f"), body).unwrap();
        check(&["-r", "-v", "-A2", "foo", "u"]);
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
    let check = |lc: &str, args: &[&str]| {
        let run = |prog, force| {
            run_prog_lc(prog, Some(dir.path()), &l.path, lc, force, args)
        };
        assert_same(
            &run(&l.grep, true),
            &run(&l.sys, false),
            false,
            &format!("{lc} {args:?}"),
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
                check(lc, &[flag, "-e", pat, "hay"]);
            }
        }
        check(lc, &["-ai", "-e", ".[^x]", "hay"]);
        check(lc, &["-aio", "-e", "x.", "hay"]);
        check(lc, &["-a", "-e", "x.$", "-e", "[^a]b", "hay"]);
        // There is no empty line after the last one.
        check(lc, &["-nxE", "-e", ".*[^a-c]?", "hay", "text"]);
        check(lc, &["-cxE", "-e", "z?[^a-c]?.?", "text"]);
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
        assert_eq!(
            norm(&got.stderr, &lay.grep),
            norm(&exp.stderr, &lay.sys),
            "stderr {args:?}"
        );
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
}
