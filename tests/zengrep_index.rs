//! Condensed index, live-watcher, and parallel-search integration tests.
//!
//! Cold walk vs warm `.zidx` parity, `--files` catalogs, PCRE2 lookarounds,
//! linked Git worktrees, `.zidx` corruption recovery, live OS watcher filters,
//! and parallel intra-file arena/dense/NUL invariants.

use std::fs::{self, File};
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::process::{Command, Output};
#[cfg(unix)]
use std::time::SystemTime;
use std::time::{Duration, UNIX_EPOCH};

use crate::util::{TestEnv, init_git_stub, write_tree};

#[cfg(unix)]
fn assert_indexed(env: &TestEnv, cwd: &Path, args: &[&str]) -> Output {
    let tel = env.cache.with_extension("tel");
    fs::create_dir_all(&tel).unwrap();
    let _ = fs::remove_file(tel.join("events.tsv"));
    let out = env
        .cmd_in(cwd)
        .env("ZRG_TELEMETRY", "1")
        .env("ZRG_TELEMETRY_DIR", &tel)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let events = fs::read_to_string(tel.join("events.tsv")).unwrap();
    assert!(
        events.contains("\tindexed_selective\t")
            || events.contains("\tindexed_fused\t"),
        "{events}"
    );
    out
}

#[cfg(unix)]
fn zidx_files(cache: &Path) -> Vec<PathBuf> {
    if !cache.is_dir() {
        return Vec::new();
    }
    fs::read_dir(cache)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "zidx"))
        .collect()
}

/// The one `.zidx` in a cache folder, read field by field straight from its bytes.
#[cfg(unix)]
struct RawZidx(Vec<u8>);

#[cfg(unix)]
impl RawZidx {
    const NO_ALWAYS_SCAN: u32 = 1 << 9;
    #[cfg(target_os = "linux")]
    const NO_MULTI_HARDLINK: u32 = 1 << 10;
    #[cfg(target_os = "linux")]
    const BOUNDED_HARDLINKS: u32 = 1 << 11;
    const FILE_ALWAYS_SCAN: u32 = 1 << 0;
    #[cfg(target_os = "linux")]
    const FILE_MULTI_HARDLINK: u32 = 1 << 5;
    const ELIDED: u32 = u32::MAX;

    fn read(cache: &Path) -> Self {
        let files = zidx_files(cache);
        assert_eq!(files.len(), 1, "{files:?}");
        Self(fs::read(&files[0]).unwrap())
    }

    fn u32_at(&self, off: usize) -> u32 {
        u32::from_ne_bytes(self.0[off..off + 4].try_into().unwrap())
    }

    /// Start of the table whose offset is stored at header byte `field`.
    fn table(&self, field: usize) -> usize {
        136 + self.u32_at(field) as usize
    }

    fn num_chunks(&self) -> u32 {
        self.u32_at(76)
    }

    fn has_flag(&self, flag: u32) -> bool {
        self.u32_at(112) & flag != 0
    }

    fn files_flagged(&self, flag: u32) -> usize {
        let files = self.table(40);
        (0..self.u32_at(44) as usize)
            .filter(|i| self.u32_at(files + i * 56 + 44) & flag != 0)
            .count()
    }

    /// `[post_offset, post_len, doc_freq, checksum]` of `tri`, or `None` when no chunk has it.
    fn tri(&self, tri: &[u8; 3]) -> Option<[u32; 4]> {
        let key = u32::from_be_bytes([0, tri[0], tri[1], tri[2]]);
        let (tris, csums) = (self.table(84), self.table(88));
        (0..self.u32_at(92) as usize)
            .find(|i| self.u32_at(tris + i * 16) == key)
            .map(|i| {
                let e = tris + i * 16;
                [
                    self.u32_at(e + 4),
                    self.u32_at(e + 8),
                    self.u32_at(e + 12),
                    self.u32_at(csums + i * 4),
                ]
            })
    }
}

/// Builds or updates the index of `repo` without starting a watcher.
#[cfg(unix)]
fn warm(env: &TestEnv, repo: &Path) -> RawZidx {
    let out = env.run_in(repo, &["--no-watch", "--zrg-warm", "."]);
    assert!(out.status.success(), "{out:?}");
    RawZidx::read(&env.cache)
}

fn set_mtime(path: &Path, secs: u64) {
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs(secs))
        .unwrap();
}

#[cfg(unix)]
fn git(cwd: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(cwd)
        .env("GIT_AUTHOR_NAME", "Example Owner")
        .env("GIT_AUTHOR_EMAIL", "example-owner@example.com")
        .env("GIT_COMMITTER_NAME", "Example Owner")
        .env("GIT_COMMITTER_EMAIL", "example-owner@example.com")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Cold walk and warm `.zidx` agree across flags, `--files` sorting, PCRE2 lookarounds, and linked worktrees.
#[test]
fn files_and_cold_vs_warm_index_parity() {
    let env = TestEnv::new("zidx_core_parity");
    let (root, repo) = (env.dir.path(), env.path("repo"));
    init_git_stub(&repo);
    write_tree(
        &repo,
        &[
            (".gitignore", "*.bak\n"),
            (".git/info/visible_note.txt", "dotgit visible note\n"),
            (".git/skip.bak", "hidden bak\n"),
            (
                "src/alpha.txt",
                "alpha beta\nAlphabet soup\nalphabet\nALPHA_ONLY_TOKEN\n",
            ),
            ("src/beta.txt", "beta only\nfixed.string\n"),
            ("src/nested/gamma.txt", "gamma word\n"),
            ("notes/small.txt", "small OVERSIZE_NEEDLE\n"),
            ("src/skip.bak", "SHOULD_STAY_IGNORED\n"),
        ],
    );
    let mut big = vec![b'x'; 180];
    big.extend_from_slice(b"\nOVERSIZE_NEEDLE\n");
    fs::write(repo.join("notes/big.bin"), &big).unwrap();

    for (rel, body, secs) in [
        ("src/oldest.rs", "fn oldest() {}\n", 1_700_000_100),
        ("src/tie_a.rs", "fn tie_a() {}\n", 1_700_000_200),
        ("src/tie_b.rs", "fn tie_b() {}\n", 1_700_000_200),
        ("src/doomed.rs", "fn doomed() {}\n", 1_700_000_250),
        ("src/newest.rs", "fn newest() {}\n", 1_700_000_300),
    ] {
        write_tree(&repo, &[(rel, body)]);
        set_mtime(&repo.join(rel), secs);
    }

    let (src, nested, alpha) = (
        repo.join("src"),
        repo.join("src/nested"),
        repo.join("src/alpha.txt"),
    );
    let (repo_s, src_s, nested_s, alpha_s) = (
        repo.to_str().unwrap(),
        src.to_str().unwrap(),
        nested.to_str().unwrap(),
        alpha.to_str().unwrap(),
    );

    let warm = env.run_in(root, &["--zrg-warm", repo_s]);
    assert!(
        warm.status.success(),
        "warm failed: {}",
        String::from_utf8_lossy(&warm.stderr)
    );
    #[cfg(unix)]
    assert_eq!(zidx_files(&env.cache).len(), 1);

    for args in [
        &["--sort", "path", "alpha", repo_s][..],
        &["--sort", "path", "-F", "fixed.string", repo_s],
        &["--sort", "path", "-i", "alphabet", repo_s],
        &["--sort", "path", "-w", "alpha", repo_s],
        &["--sort", "path", "-v", "alpha", alpha_s],
        &["--sort", "path", "-c", "alpha", repo_s],
        &["--sort", "path", "-l", "gamma", repo_s],
        &["--sort", "path", "gamma", nested_s],
        &["--sort", "path", "SHOULD_STAY_IGNORED", repo_s],
        &["--files", "--sort", "path", repo_s],
        &["--files", "--sort", "modified", repo_s],
        &["--files", "--sortr", "modified", repo_s],
        &["--files", "--sort", "path", src_s],
    ] {
        env.index_parity_in(root, args);
    }

    let sized = env.index_parity_in(
        root,
        &[
            "--sort",
            "path",
            "-l",
            "--max-filesize",
            "40",
            "OVERSIZE_NEEDLE",
            repo_s,
        ],
    );
    assert!(
        sized.contains("small.txt") && !sized.contains("big.bin"),
        "{sized}"
    );

    let hidden = env.index_parity_in(
        root,
        &["--files", "--hidden", "--sort", "path", repo_s],
    );
    assert!(
        hidden.contains(".git/info/visible_note.txt")
            && !hidden.contains("skip.bak"),
        "{hidden}"
    );

    fs::write(repo.join("src/alpha.txt"), "fresh live FRESH_EDIT_TOKEN\n")
        .unwrap();
    fs::remove_file(repo.join("src/doomed.rs")).unwrap();
    write_tree(&repo, &[("src/brand_new.rs", "fn brand_new() {}\n")]);
    set_mtime(&repo.join("src/brand_new.rs"), 1_700_000_400);
    assert!(
        env.index_parity_in(
            root,
            &["--sort", "path", "FRESH_EDIT_TOKEN", repo_s]
        )
        .contains("alpha.txt")
    );
    assert!(
        env.index_parity_in(
            root,
            &["--sort", "path", "ALPHA_ONLY_TOKEN", repo_s]
        )
        .is_empty()
    );
    let after_files =
        env.index_parity_in(root, &["--files", "--sort", "path", repo_s]);
    assert!(
        after_files.contains("brand_new.rs")
            && !after_files.contains("doomed.rs"),
        "{after_files}"
    );

    #[cfg(all(unix, feature = "pcre2"))]
    {
        write_tree(
            &repo,
            &[
                (
                    "look.py",
                    "def fetch_court_ruling(client: AsyncClient):\n    prod_client = AsyncClient()\n    test_AsyncClient = None\n    dev_client = 1\n    client()\n",
                ),
                (
                    "bundle.js",
                    &format!(
                        "pcre2_head_tok{}pcre2_far_tail\n",
                        "x".repeat(72_000)
                    ),
                ),
            ],
        );
        assert!(env.run_in(root, &["--zrg-warm", repo_s]).status.success());
        assert_indexed(
            &env,
            root,
            &[
                "--index",
                "-P",
                "--sort",
                "path",
                r"(?<=def )fetch_[a-z_]+",
                repo_s,
            ],
        );
        for pat in [
            r"(?<=def )fetch_[a-z_]+",
            r"fetch_court_\w+(?=\(client:\s*AsyncClient\))",
            r"(?<!test_)AsyncClient",
            r"(?<=prod_)client",
            "pcre2_head_tok(?=.*pcre2_far_tail)",
        ] {
            let out = env
                .index_parity_in(root, &["-P", "--sort", "path", pat, repo_s]);
            assert!(!out.is_empty(), "{pat}");
            if pat == r"(?<=prod_)client" {
                assert!(
                    out.contains("prod_client") && !out.contains("dev_client"),
                    "{out}"
                );
            }
        }
    }

    #[cfg(unix)]
    if Command::new("git")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let (main_repo, wt_repo) = (env.path("main"), env.path("worker"));
        fs::create_dir_all(main_repo.join("src")).unwrap();
        for i in 0..16 {
            fs::write(
                main_repo.join(format!("src/mod_{i:02}.rs")),
                format!("pub fn shared_fn_{i}() {{ \"shared_tok_{i}\" }}\n"),
            )
            .unwrap();
        }
        git(&main_repo, &["init", "-q"]);
        git(&main_repo, &["add", "."]);
        git(&main_repo, &["commit", "-q", "-m", "initial"]);
        git(
            &main_repo,
            &["worktree", "add", "--detach", "-q", wt_repo.to_str().unwrap()],
        );
        write_tree(
            &wt_repo,
            &[
                (
                    "src/mod_03.rs",
                    "pub fn edited() { \"wt_local_edit_tok\" }\n",
                ),
                (
                    "src/untracked.rs",
                    "pub const U: &str = \"wt_untracked_tok\";\n",
                ),
            ],
        );
        write_tree(
            &main_repo,
            &[(
                "src/ita_main.rs",
                "pub const ITA_M: &str = \"ita_main_tok\";\n",
            )],
        );
        git(&main_repo, &["add", "-N", "src/ita_main.rs"]);
        git(&wt_repo, &["add", "-N", "src/untracked.rs"]);

        for version in ["2", "4"] {
            git(&main_repo, &["update-index", "--index-version", version]);
            git(&wt_repo, &["update-index", "--index-version", version]);
            let v_env = TestEnv {
                cache: env.path(&format!("cache-v{version}")),
                ..env.clone()
            };
            fs::create_dir_all(&v_env.cache).unwrap();
            assert!(
                v_env
                    .run_in(root, &["--zrg-warm", main_repo.to_str().unwrap()])
                    .status
                    .success()
            );
            let seeded = assert_indexed(
                &v_env,
                &wt_repo,
                &["--sort", "path", "wt_local_edit_tok"],
            );
            assert!(
                String::from_utf8_lossy(&seeded.stdout).contains("mod_03.rs")
            );
            for args in [
                &["--sort", "path", "shared_tok_07"][..],
                &["--sort", "path", "wt_untracked_tok"][..],
                &["--files", "--sort", "path"][..],
            ] {
                v_env.index_parity_in(&wt_repo, args);
            }
        }

        let fleet_env =
            TestEnv { cache: env.path("cache-fleet"), ..env.clone() };
        let expected = fleet_env.run_in(
            &wt_repo,
            &["--no-index", "--sort", "path", "shared_tok_11"],
        );
        assert!(
            fleet_env
                .run_in(root, &["--zrg-warm", wt_repo.to_str().unwrap()])
                .status
                .success()
        );
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    let out = fleet_env.run_in(
                        &wt_repo,
                        &["--sort", "path", "shared_tok_11"],
                    );
                    assert_eq!(
                        (out.status.code(), &out.stdout),
                        (expected.status.code(), &expected.stdout)
                    );
                });
            }
        });
    }
}

/// Damaged or mutated `.zidx` catalogs never panic and fall back cleanly to cold walks.
#[cfg(unix)]
#[test]
fn corrupt_zidx_recovery_and_cache_lifecycle() {
    use std::os::unix::fs::symlink;

    let env = TestEnv::new("zidx_corrupt_lifecycle");
    let (root, cache, repo, vanish) =
        (env.dir.path(), &env.cache, env.path("repo"), env.path("vanish"));
    let missing = TestEnv { cache: env.path("missing-cache"), ..env.clone() };
    init_git_stub(&repo);
    write_tree(
        &repo,
        &[
            (".gitignore", "*.bak\nsecret/\n"),
            ("src/alpha.txt", "alpha\nCORRUPT_ZIDX_SURVIVOR\nsecond line\n"),
            ("src/nested/gamma.txt", "gamma\nCORRUPT_ZIDX_SURVIVOR\n"),
            ("notes/empty.txt", ""),
            ("notes/no_nl.txt", "no newline at eof"),
            ("notes/文件.txt", "unicode\nCORRUPT_ZIDX_SURVIVOR\n"),
            (".hidden_tok.txt", "HIDDEN_SHOULD_STAY\n"),
            ("skip.bak", "IGNORED_BAK_TOKEN\n"),
            ("secret/hidden_dir.txt", "SECRET_DIR_TOKEN\n"),
        ],
    );
    symlink("alpha.txt", repo.join("src/link.txt")).unwrap();
    write_tree(&vanish, &[("temp.txt", "ephemeral\n")]);

    let repo_s = repo.to_str().unwrap();
    assert!(
        missing.run_in(root, &["--zrg-status"]).status.success()
            && !missing.cache.exists()
    );

    assert!(
        env.run_in(
            root,
            &["--no-watch", "--zrg-warm", repo_s, vanish.to_str().unwrap()]
        )
        .status
        .success()
    );
    fs::remove_dir_all(&vanish).unwrap();
    let status_txt =
        String::from_utf8_lossy(&env.run_in(root, &["--zrg-status"]).stdout)
            .into_owned();
    assert!(
        status_txt.contains("Cached indexes:")
            && status_txt.contains("[unmounted/missing]"),
        "{status_txt}"
    );

    let catalogs = zidx_files(cache);
    assert!(!catalogs.is_empty());
    let clean = catalogs
        .iter()
        .map(|p| fs::read(p).unwrap())
        .max_by_key(|b| b.len())
        .unwrap();
    let expected_magic: &[u8] =
        if cfg!(target_endian = "big") { b"ZRGIDB10" } else { b"ZRGIDX10" };
    assert!(clean.len() > 136 && clean.starts_with(expected_magic));

    let sorted_lines = |b: &[u8]| -> Vec<u8> {
        let mut ls: Vec<&[u8]> =
            b.split(|&c| c == b'\n').filter(|l| !l.is_empty()).collect();
        ls.sort_unstable();
        ls.join(&b'\n')
    };
    let modes: [&[&str]; 4] = [
        &["-n", "-F", "CORRUPT_ZIDX_SURVIVOR", repo_s],
        &["-l", "-F", "CORRUPT_ZIDX_SURVIVOR", repo_s],
        &["--files", repo_s],
        &["--files", "--sort", "path", repo_s],
    ];
    let truth: Vec<(Option<i32>, Vec<u8>)> = modes
        .iter()
        .map(|args| {
            let mut full = vec!["--no-index", "--no-watch"];
            full.extend_from_slice(args);
            let out = env.run_in(root, &full);
            (out.status.code(), sorted_lines(&out.stdout))
        })
        .collect();

    let mut bad_magic = clean.clone();
    bad_magic[..4].copy_from_slice(b"XXXX");
    let mut flipped = clean.clone();
    flipped[clean.len() / 2] ^= 0xFF;
    let mut junk = clean.clone();
    junk.push(0x42);

    let mut payloads: Vec<Vec<u8>> =
        vec![bad_magic, clean[..16].to_vec(), Vec::new(), flipped, junk];
    for seed in 0..24u64 {
        let mut rng = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let mut out = clean.clone();
        match seed % 4 {
            0 => out.truncate((next() as usize) % (out.len() + 1)),
            1 => {
                let align = if next() & 1 == 0 { 4 } else { 8 };
                let off = ((next() as usize) % (out.len() / align)) * align;
                let w: u64 =
                    [u64::MAX, 0x8000_0000, 0, next()][(next() % 4) as usize];
                out[off..off + align]
                    .copy_from_slice(&w.to_ne_bytes()[..align]);
            }
            2 => {
                let at = (next() as usize) % out.len();
                let bad: &[u8] = [&[0xff][..], &[0xc0, 0xaf], &[0], b".."]
                    [(next() % 4) as usize];
                for (i, &b) in bad.iter().enumerate() {
                    if let Some(slot) = out.get_mut(at + i) {
                        *slot = b;
                    }
                }
            }
            _ => {
                for _ in 0..=next() % 8 {
                    let bit = (next() as usize) % (out.len() * 8);
                    out[bit / 8] ^= 1 << (bit % 8);
                }
            }
        }
        payloads.push(out);
    }

    for (idx, payload) in payloads.iter().enumerate() {
        for path in &catalogs {
            fs::write(path, payload).unwrap();
        }
        let mode = idx % modes.len();
        let out = env
            .cmd_in(root)
            .env("ZRG_WATCH", "0")
            .args(["--no-watch"])
            .args(modes[mode])
            .output()
            .unwrap();
        assert_eq!(
            (out.status.code(), sorted_lines(&out.stdout)),
            truth[mode],
            "case {idx}"
        );
    }

    let keep = cache.join("keep_me_safe.txt");
    fs::write(&keep, "user file\n").unwrap();
    assert!(env.run_in(root, &["--zrg-clear-cache"]).status.success());
    assert!(keep.is_file() && zidx_files(cache).is_empty());
}

/// Live OS watcher matches `--no-index` across BOM, dotfiles, globs, skipped dirs, `--files`, `--json`, `--stats`, and live edits.
#[cfg(target_os = "linux")]
#[test]
fn live_watcher_scoping_filters_and_live_edits() {
    use std::os::unix::fs::symlink;

    let env = TestEnv::new("zidx_live_watcher");
    let repo = env.path("repo");
    init_git_stub(&repo);
    write_tree(
        &repo,
        &[
            (".gitignore", "ignored_secret.rs\nvendor/\n.vscode/\n"),
            ("Cargo.toml", "[package]\nname = \"demo\"\n"),
            ("a/x.rs", "fn ORDER_CHECK_TOKEN() {}\n"),
            ("a-b/x.rs", "fn ORDER_CHECK_TOKEN() {}\n"),
            ("src/main.rs", "fn normal_rust_entry() {}\n"),
            ("src/.dot_in_src.rs", "fn SUBFOLDER_GLOB_TOKEN() {}\n"),
            ("src/nested/sub.rs", "fn SUBFOLDER_GLOB_TOKEN() {}\n"),
            (
                "src/nested/.vscode/settings.json",
                "{\"k\":\"SKIPPED_IDE_DIR_TOKEN\"}\n",
            ),
            ("src/ignored_secret.rs", "fn SUBFOLDER_GLOB_TOKEN() {}\n"),
            ("ignored_secret.rs", "fn IGNORED_SECRET_RS_TOKEN() {}\n"),
            ("vendor/skip.rs", "fn IGNORED_SECRET_RS_TOKEN() {}\n"),
            (".hidden_mod.rs", "fn DOTFILE_TYPE_TOKEN() {}\n"),
            ("docs/guide/intro.rs", "fn SUBFOLDER_GLOB_TOKEN() {}\n"),
            ("docs/tests/nested_test.rs", "fn SUBFOLDER_GLOB_TOKEN() {}\n"),
            ("docs/UPPER_CASE.RS", "fn SUBFOLDER_GLOB_TOKEN() {}\n"),
            ("submod_file/.git", "gitdir: ../.git/modules/submod_file\n"),
            ("submod_file/lib.rs", "fn SUBMOD_ENTRY_TOKEN() {}\n"),
            ("submod_dir/.git/HEAD", "ref: refs/heads/main\n"),
            ("submod_dir/lib.rs", "fn SUBMOD_ENTRY_TOKEN() {}\n"),
            ("foo.json/inside.rs", "fn NEG_GLOB_VS_TYPE_TOKEN() {}\n"),
            ("top.json", "{\"k\":\"NEG_GLOB_VS_TYPE_TOKEN\"}\n"),
            ("composer.lock", "{\"k\":\"NEG_GLOB_VS_TYPE_TOKEN\"}\n"),
            (
                "src/kern.c",
                "#include \"kern.h\"\nint BRACKET_TYPE_TOKEN = 1;\n",
            ),
            ("src/kern.H", "// C++ header BRACKET_TYPE_TOKEN\n"),
            ("src/algo.cpp", "int BRACKET_TYPE_TOKEN() { return 2; }\n"),
            (".bashrc", "export SH_DOTFILE_TOKEN=1\n"),
            ("Makefile", "all: # MAKE_BRACKET_TOKEN\n"),
        ],
    );
    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend_from_slice(b"fn BOM_ALWAYS_SCAN_TOKEN() {}\n");
    fs::write(repo.join("src/bom.rs"), &bom).unwrap();
    fs::write(repo.join("src/blob.rs"), b"fn BIN_PROBE() {}\0binary_tail\n")
        .unwrap();
    symlink("../Cargo.toml", repo.join("src/cargo_link.toml")).unwrap();
    symlink("../docs", repo.join("src/docs_link")).unwrap();

    assert!(
        env.cmd_in(&repo)
            .args(["--zrg-warm", "."])
            .env("ZRG_WATCH", "1")
            .env("ZRG_WATCH_IDLE_SECS", "5")
            .output()
            .unwrap()
            .status
            .success()
    );
    for _ in 0..30 {
        let st =
            env.cmd_in(&repo).args(["--zrg-status", "."]).output().unwrap();
        if String::from_utf8_lossy(&st.stdout)
            .contains("Active ephemeral OS watchers: 1")
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    for args in [
        &["--sort", "path", "-t", "rust", "BOM_ALWAYS_SCAN_TOKEN"][..],
        &["--sort", "path", "-t", "rust", "DOTFILE_TYPE_TOKEN"],
        &["-t", "rust", "NONEXISTENT_WATCHER_TOKEN"],
        &["--sort", "path", "-T", "json", "NEG_GLOB_VS_TYPE_TOKEN"],
        &["--sort", "path", "-g", "Cargo.toml", "package"],
        &["--sort", "path", "-g", "!composer.lock", "NEG_GLOB_VS_TYPE_TOKEN"],
        &["--sort", "path", "-g", "!*.{toml,json}", "NEG_GLOB_VS_TYPE_TOKEN"],
        &[
            "--sort",
            "path",
            "-g",
            "!src/**",
            "-t",
            "rust",
            "SUBFOLDER_GLOB_TOKEN",
        ],
        &["--sort", "path", "-g", "*.rs", "IGNORED_SECRET_RS_TOKEN"],
        &[
            "--sort",
            "path",
            "-g",
            "docs/**/*.rs",
            "-g",
            "!**/tests/**",
            "SUBFOLDER_GLOB_TOKEN",
        ],
        &["--sort", "path", "--iglob", "SRC/**", "SUBFOLDER_GLOB_TOKEN"],
        &["--sort", "path", "-t", "c", "BRACKET_TYPE_TOKEN"],
        &["--sort", "path", "-t", "sh", "SH_DOTFILE_TOKEN"],
        &["--sort", "path", "-g", "*.[chH]", "BRACKET_TYPE_TOKEN"],
        &["--sort", "path", "-g", "[Mm]akefile", "MAKE_BRACKET_TOKEN"],
        &["--sort", "path", "-d", "1", "SUBFOLDER_GLOB_TOKEN", "src"],
        &["--sort", "path", "-g", "submod_file/**", "gitdir"],
        &["--sort", "path", "-g", "vendor/**", "IGNORED_SECRET_RS_TOKEN"],
        &["--sort", "path", "-g", "src/**", "SKIPPED_IDE_DIR_TOKEN"],
        &[
            "--sort",
            "path",
            "-g",
            "src/**",
            "-g",
            "!**/.vscode/**",
            "SKIPPED_IDE_DIR_TOKEN",
        ],
        &[
            "--sort",
            "path",
            "-g",
            "{src,docs}/**/*.rs",
            "SUBFOLDER_GLOB_TOKEN",
        ],
        &["--files", "--sort", "path", "-d", "2"],
        &["--files", "--sortr", "path", "src", "docs"],
        &["--files", "--sort", "path", "-g", "src/**"],
        &["--files", "--sort", "path", "-g", "{src,docs}/**"],
        &["--files", "--sort", "modified", "-t", "rust"],
        &["--files", "--sortr", "modified"],
    ] {
        let mut cold_args = vec!["--no-index"];
        cold_args.extend_from_slice(args);
        let c = env.cmd_in(&repo).args(&cold_args).output().unwrap();
        for watch_val in ["1", "0"] {
            let w = env
                .cmd_in(&repo)
                .args(args)
                .env("ZRG_WATCH", watch_val)
                .output()
                .unwrap();
            assert_eq!(
                (w.status.code(), &w.stdout, &w.stderr),
                (c.status.code(), &c.stdout, &c.stderr),
                "watch={watch_val} {args:?}"
            );
        }
    }

    for fargs in [
        &["--files"][..],
        &["--files", "src//", "./docs"],
        &["--files", "-t", "rust", "-g", "!src/**"],
        &["--files", "-g", "docs/**/*.rs"],
    ] {
        let mut cold_args = vec!["--no-index"];
        cold_args.extend_from_slice(fargs);
        let w = env
            .cmd_in(&repo)
            .args(fargs)
            .env("ZRG_WATCH", "1")
            .output()
            .unwrap();
        let c = env.cmd_in(&repo).args(&cold_args).output().unwrap();
        let mut wl: Vec<&[u8]> = w
            .stdout
            .split(|&b| b == b'\n')
            .filter(|s| !s.is_empty())
            .collect();
        let mut cl: Vec<&[u8]> = c
            .stdout
            .split(|&b| b == b'\n')
            .filter(|s| !s.is_empty())
            .collect();
        wl.sort_unstable();
        cl.sort_unstable();
        assert_eq!((w.status.code(), wl), (c.status.code(), cl), "{fargs:?}");
    }

    let strip_json = |raw: &[u8]| -> Vec<serde_json::Value> {
        let mut recs: Vec<serde_json::Value> = String::from_utf8_lossy(raw)
            .lines()
            .map(|l| {
                let mut v: serde_json::Value =
                    serde_json::from_str(l).unwrap();
                if let Some(data) =
                    v.get_mut("data").and_then(|d| d.as_object_mut())
                {
                    data.remove("elapsed_total");
                    if let Some(st) =
                        data.get_mut("stats").and_then(|s| s.as_object_mut())
                    {
                        st.remove("elapsed");
                    }
                }
                v
            })
            .collect();
        recs.sort_by_key(|v| v.to_string());
        recs
    };
    for jargs in [
        &["--json", "--sort", "path", "BIN_PROBE"][..],
        &[
            "--json",
            "--sort",
            "path",
            "-g",
            "{src,docs}/**/*.rs",
            "SUBFOLDER_GLOB_TOKEN",
        ],
        &["--json", "-t", "rust", "NONEXISTENT_WATCHER_TOKEN"],
    ] {
        let mut cold_args = vec!["--no-index"];
        cold_args.extend_from_slice(jargs);
        let w = env
            .cmd_in(&repo)
            .args(jargs)
            .env("ZRG_WATCH", "1")
            .output()
            .unwrap();
        let c = env.cmd_in(&repo).args(&cold_args).output().unwrap();
        assert_eq!(
            (w.status.code(), strip_json(&w.stdout)),
            (c.status.code(), strip_json(&c.stdout)),
            "{jargs:?}"
        );
    }

    let strip_stats = |raw: &[u8]| -> Vec<String> {
        String::from_utf8_lossy(raw)
            .lines()
            .filter(|l| {
                !l.ends_with("seconds spent searching")
                    && !l.ends_with("seconds total")
            })
            .map(str::to_owned)
            .collect()
    };
    for sargs in [
        &["--stats", "--sort", "path", "BIN_PROBE"][..],
        &[
            "--stats",
            "-c",
            "--sort",
            "path",
            "-t",
            "rust",
            "ORDER_CHECK_TOKEN",
        ],
        &[
            "--stats",
            "--sort",
            "path",
            "-t",
            "rust",
            "-g",
            "!src/**",
            "SUBFOLDER_GLOB_TOKEN",
        ],
    ] {
        let mut cold_args = vec!["--no-index"];
        cold_args.extend_from_slice(sargs);
        let w = env
            .cmd_in(&repo)
            .args(sargs)
            .env("ZRG_WATCH", "1")
            .output()
            .unwrap();
        let c = env.cmd_in(&repo).args(&cold_args).output().unwrap();
        assert_eq!(
            (w.status.code(), strip_stats(&w.stdout)),
            (c.status.code(), strip_stats(&c.stdout)),
            "{sargs:?}"
        );
    }

    // Live file edits, new `.zshrc` dotfile, and `.gitignore` invalidation.
    fs::write(
        repo.join("src/main.rs"),
        "pub const LIVE_EDIT_TOK_771: usize = 1;\n",
    )
    .unwrap();
    fs::write(repo.join(".zshrc"), "export WATCHER_ZSH_DOT_993=1\n").unwrap();
    assert_eq!(
        env.cmd_in(&repo)
            .env("ZRG_WATCH", "1")
            .args(["-l", "LIVE_EDIT_TOK_771"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        env.cmd_in(&repo)
            .env("ZRG_WATCH", "1")
            .args(["-t", "zsh", "-l", "WATCHER_ZSH_DOT_993"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    fs::write(
        repo.join(".gitignore"),
        "ignored_secret.rs\nvendor/\n.vscode/\nsrc/main.rs\n",
    )
    .unwrap();
    assert_eq!(
        env.cmd_in(&repo)
            .env("ZRG_WATCH", "1")
            .args(["-l", "LIVE_EDIT_TOK_771"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );

    // Root `.gitignore` added after cold `.zidx` build is honored when watcher attaches on a scoped subdirectory.
    let repo2 = env.path("repo_scoped");
    init_git_stub(&repo2);
    write_tree(
        &repo2,
        &[
            ("src/sub/keep.rs", "fn rare_scoped_tok() {}\n"),
            ("src/sub/secret.log", "rare_scoped_tok\n"),
        ],
    );
    assert!(
        env.cmd_in(&repo2)
            .args(["--zrg-warm", "."])
            .env("ZRG_WATCH", "0")
            .output()
            .unwrap()
            .status
            .success()
    );
    write_tree(&repo2, &[(".gitignore", "*.log\n")]);
    let scoped = repo2.join("src/sub");
    let out_w = env
        .cmd_in(&repo2)
        .args([
            "--sort",
            "path",
            "-n",
            "rare_scoped_tok",
            scoped.to_str().unwrap(),
        ])
        .env("ZRG_WATCH", "1")
        .output()
        .unwrap();
    let out_c = env
        .cmd_in(&repo2)
        .args([
            "--no-index",
            "--sort",
            "path",
            "-n",
            "rare_scoped_tok",
            scoped.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        (out_w.status.code(), &out_w.stdout),
        (out_c.status.code(), &out_c.stdout)
    );
    assert!(!String::from_utf8_lossy(&out_w.stdout).contains("secret.log"));

    let _ = env
        .cmd_in(&repo)
        .args(["--zrg-watch-internal", "--stop-all"])
        .output();
}

/// A watcher left running by another engine build is neither believed nor allowed to block a new one.
#[cfg(target_os = "linux")]
#[test]
fn watcher_from_another_engine_build_is_ignored() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    let env = TestEnv::new("zidx_other_engine_watcher");
    let repo = env.path("repo");
    init_git_stub(&repo);
    write_tree(
        &repo,
        &[("a.txt", "OLD_ENGINE_TOKEN\n"), ("b.txt", "other\n")],
    );
    assert!(
        env.cmd_in(&repo)
            .args(["--zrg-warm", "."])
            .env("ZRG_WATCH", "0")
            .output()
            .unwrap()
            .status
            .success()
    );
    let root_hash = zidx_files(&env.cache)[0]
        .file_stem()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // Old engines name both files after the bare root hash. This one answers every query with
    // "clean, zero candidate files".
    let old_sock = env.cache.join(format!("{root_hash}.wsock"));
    let old_lock =
        File::create(env.cache.join(format!("{root_hash}.wlock"))).unwrap();
    old_lock.lock().unwrap();
    // `sun_path` is short, so bind through the current directory's descriptor.
    let cache_dir = File::open(&env.cache).unwrap();
    let via_fd = format!(
        "/dev/fd/{}/{root_hash}.wsock",
        std::os::fd::AsRawFd::as_raw_fd(&cache_dir)
    );
    let listener = UnixListener::bind(via_fd).unwrap();
    std::thread::spawn(move || {
        while let Ok((mut conn, _)) = listener.accept() {
            let _ = conn.read(&mut [0u8; 4096]);
            let _ = conn.write_all(&[3, 1, 0, 0]);
        }
    });

    let search = || {
        env.cmd_in(&repo)
            .args(["-l", "OLD_ENGINE_TOKEN"])
            .env("ZRG_WATCH", "1")
            .output()
            .unwrap()
    };
    assert_eq!(search().stdout, b"a.txt\n");
    assert!(
        env.cmd_in(&repo)
            .args(["--zrg-warm", "."])
            .env("ZRG_WATCH", "1")
            .output()
            .unwrap()
            .status
            .success()
    );
    let own_watcher_started = (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(20));
        fs::read_dir(&env.cache).unwrap().map(|e| e.unwrap().path()).any(|p| {
            p.extension().is_some_and(|e| e == "wsock") && p != old_sock
        })
    });
    assert!(
        own_watcher_started,
        "the other build's lock must not block this build's watcher"
    );
    assert_eq!(search().stdout, b"a.txt\n");
    let _ = env
        .cmd_in(&repo)
        .args(["--zrg-watch-internal", "--stop-all"])
        .output();
}

/// The index never hides what a plain walk finds: a line ending inside the searcher's 3-byte BOM
/// probe is searched before a later NUL, and global excludes anchor to the working directory.
#[cfg(unix)]
#[test]
fn index_agrees_with_walk_on_early_nul_and_anchored_global_excludes() {
    let env = TestEnv::new("zidx_walk_parity");
    let repo = env.path("repo");
    init_git_stub(&repo);
    let excludes = env.path("xdg/git/ignore");
    fs::create_dir_all(excludes.parent().unwrap()).unwrap();
    fs::write(&excludes, "/notes\n").unwrap();
    write_tree(
        &repo,
        &[
            ("sub/notes/a.txt", "PARITY_TOKEN\n"),
            ("sub/b.txt", "PARITY_TOKEN\n"),
        ],
    );
    fs::write(repo.join("nul.bin"), b"q\nPARITY_TOKEN\n\0").unwrap();
    fs::write(repo.join("early.bin"), b"PARITY_TOKEN\n\0").unwrap();
    // The match is in the 3-byte first read here, and only there.
    fs::write(repo.join("probe.bin"), b"zq\nother text\n\0").unwrap();

    let run = |dir: &Path, args: &[&str]| {
        let mut cmd = env.cmd_in(dir);
        cmd.args(args)
            .env("ZRG_WATCH", "0")
            .env("XDG_CONFIG_HOME", env.path("xdg"))
            .env_remove("GIT_CONFIG_GLOBAL");
        cmd.env("GIT_CONFIG_NOSYSTEM", "1").env("HOME", env.path("no-home"));
        String::from_utf8(cmd.output().unwrap().stdout).unwrap()
    };
    // The shared index is built from a subdirectory, then searched from there and from the root.
    run(&repo.join("sub"), &["--zrg-warm", ".."]);
    for (dir, want) in [
        (repo.join("sub"), "b.txt\n"),
        (repo.clone(), "sub/b.txt\nsub/notes/a.txt\n"),
    ] {
        let args = ["--sort", "path", "-l", "PARITY_TOKEN"];
        assert_eq!(run(&dir, &[&["--index"], &args[..]].concat()), want);
        assert_eq!(run(&dir, &[&["--no-index"], &args[..]].concat()), want);
    }
    for mode in ["--index", "--no-index"] {
        assert_eq!(
            run(&repo, &[mode, "-l", "zq|PARITY_ABSENT", "-g", "*.bin"]),
            "probe.bin\n",
            "{mode}"
        );
    }
}

/// Publishing an index drops unused, orphaned, and over-cap indexes, but never one searched recently.
#[cfg(unix)]
#[test]
fn unused_cached_indexes_are_pruned() {
    use std::fs::FileTimes;
    use std::time::SystemTime;

    let env = TestEnv::new("zidx_prune");
    let days_idle = |path: &Path, days: u64| {
        let t = SystemTime::now() - Duration::from_secs(days * 86_400 + 60);
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(FileTimes::new().set_accessed(t).set_modified(t))
            .unwrap();
    };
    let warm = |name: &str| -> PathBuf {
        let (repo, before) = (env.path(name), zidx_files(&env.cache));
        init_git_stub(&repo);
        write_tree(&repo, &[("a.txt", "PRUNE_TOKEN\n")]);
        let out = env
            .cmd_in(&repo)
            .args(["--zrg-warm", "."])
            .env("ZRG_WATCH", "0")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        zidx_files(&env.cache)
            .into_iter()
            .find(|p| !before.contains(p))
            .expect("a new index")
    };
    let (unused, searched) = (warm("unused"), warm("searched"));
    let fake = |digit: &str, ext: &str, len: u64| -> PathBuf {
        let path = env.cache.join(format!("{}.{ext}", digit.repeat(32)));
        File::create(&path).unwrap().set_len(len).unwrap();
        path
    };
    // Sparse stand-ins: 3 GiB each, so only one of them fits under the 4 GiB cap.
    let (big_older, big_newer) =
        (fake("a", "zidx", 3 << 30), fake("b", "zidx", 3 << 30));
    let (dead_lock, held_lock) =
        (fake("c", "wlock", 0), fake("d", "wlock", 0));
    let half_built = fake("e", "zidx.tmp.1", 10);
    let holder = File::open(&held_lock).unwrap();
    holder.lock().unwrap();

    for (path, days) in [
        (&unused, 15),
        (&searched, 15),
        (&big_older, 5),
        (&big_newer, 3),
        (&dead_lock, 15),
        (&held_lock, 15),
        (&half_built, 2),
    ] {
        days_idle(path, days);
    }
    let mtime = fs::metadata(&searched).unwrap().modified().unwrap();
    assert_eq!(
        env.cmd_in(&env.path("searched"))
            .args(["-l", "PRUNE_TOKEN"])
            .env("ZRG_WATCH", "0")
            .output()
            .unwrap()
            .stdout,
        b"a.txt\n"
    );
    assert_eq!(
        fs::metadata(&searched).unwrap().modified().unwrap(),
        mtime,
        "recording a use must keep the mtime"
    );

    let fresh = warm("fresh");
    let kept = |p: &PathBuf| p.exists();
    assert_eq!(
        [&unused, &big_older, &dead_lock, &half_built].map(kept),
        [false; 4]
    );
    assert_eq!(
        [&searched, &big_newer, &held_lock, &fresh].map(kept),
        [true; 4]
    );
}

/// Parallel intra-file search matches sequential `-j1` byte-for-byte and honors late binary NULs.
#[cfg(unix)]
#[test]
fn parallel_intra_file_arena_dense_and_late_nul_parity() {
    let env = TestEnv::new("zrg_parallel_file");
    let root = env.path("logs");
    fs::create_dir_all(&root).unwrap();
    let log_path = root.join("service.log");
    let mut buf = String::with_capacity(1_800_000);
    for idx in 0..28_000usize {
        if idx == 3_300 {
            buf.push_str(&"X".repeat(42_000));
            buf.push_str(" SPARSE_ARENA_TOKEN boundary_crossing\n");
        } else if idx % 1_750 == 17 {
            buf.push_str(&format!(
                "row={idx} DENSE_COMMON_ROW SPARSE_ARENA_TOKEN hit\n"
            ));
        } else {
            buf.push_str(&format!("row={idx} DENSE_COMMON_ROW steady_state_ok_payload_0123456789\n"));
        }
    }
    fs::write(&log_path, buf.as_bytes()).unwrap();
    let p_str = log_path.to_str().unwrap();

    for flags in [
        &["-n", "-b", "--color=never", "SPARSE_ARENA_TOKEN", p_str][..],
        &["-c", "SPARSE_ARENA_TOKEN", p_str],
        &["-n", "-b", "--color=never", "DENSE_COMMON_ROW", p_str],
        &["-c", "DENSE_COMMON_ROW", p_str],
        &["-l", "DENSE_COMMON_ROW", p_str],
    ] {
        let par = env.cmd_in(&root).arg("-j8").args(flags).output().unwrap();
        let seq = env.cmd_in(&root).arg("-j1").args(flags).output().unwrap();
        assert_eq!(
            (par.status.code(), &par.stdout, &par.stderr),
            (seq.status.code(), &seq.stdout, &seq.stderr),
            "{flags:?}"
        );
    }

    let strip_timing = |raw: &[u8]| -> Vec<serde_json::Value> {
        String::from_utf8_lossy(raw)
            .lines()
            .map(|l| {
                let mut v: serde_json::Value =
                    serde_json::from_str(l).unwrap();
                if let Some(data) =
                    v.get_mut("data").and_then(|d| d.as_object_mut())
                {
                    data.remove("elapsed_total");
                    if let Some(st) =
                        data.get_mut("stats").and_then(|s| s.as_object_mut())
                    {
                        st.remove("elapsed");
                    }
                }
                v
            })
            .collect()
    };
    let par_j = env
        .cmd_in(&root)
        .args(["-j8", "--json", "SPARSE_ARENA_TOKEN", p_str])
        .output()
        .unwrap();
    let seq_j = env
        .cmd_in(&root)
        .args(["-j1", "--json", "SPARSE_ARENA_TOKEN", p_str])
        .output()
        .unwrap();
    assert_eq!(
        (par_j.status.code(), strip_timing(&par_j.stdout)),
        (seq_j.status.code(), strip_timing(&seq_j.stdout))
    );

    let late_dir = env.path("late_nul");
    fs::create_dir_all(&late_dir).unwrap();
    let mut payload = vec![b'a'; 4_500_000];
    for pos in (79..payload.len()).step_by(80) {
        payload[pos] = b'\n';
    }
    payload[2_350_010] = 0;
    let needle = b"\nLATE_NUL_RACE_NEEDLE_991\n";
    payload[4_250_000..4_250_000 + needle.len()].copy_from_slice(needle);
    fs::write(late_dir.join("late_nul.log"), &payload).unwrap();
    let late_s = late_dir.to_str().unwrap();
    let suppressed = env.run_in(
        env.dir.path(),
        &[
            "--no-index",
            "--sort",
            "path",
            "-l",
            "LATE_NUL_RACE_NEEDLE_991",
            late_s,
        ],
    );
    assert_eq!(
        (suppressed.status.code(), suppressed.stdout.is_empty()),
        (Some(1), true)
    );
    assert_eq!(
        env.run_in(
            env.dir.path(),
            &[
                "--no-index",
                "--sort",
                "path",
                "-a",
                "-l",
                "LATE_NUL_RACE_NEEDLE_991",
                late_s
            ]
        )
        .status
        .code(),
        Some(0)
    );
}

/// Regression for changed-directory rescan with `-g 'src/**'` on `.` and `./` explicit roots.
#[cfg(unix)]
#[test]
fn glob_search_on_dot_and_dot_slash_sees_new_files_in_changed_dir() {
    let env = TestEnv::new("zrg_dot_glob_changed_dir");
    let root = env.path("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/old.rs"), "const OLD_TOKEN: &str = \"alpha\";\n")
        .unwrap();
    assert!(
        env.cmd_in(&root)
            .args(["--zrg-warm", "."])
            .env("ZRG_WATCH", "0")
            .output()
            .unwrap()
            .status
            .success()
    );

    // Create a brand-new file inside `src/` so `src/` becomes a changed dir relative to the index.
    fs::write(
        root.join("src/added.rs"),
        "const NEW_GLOB_NEEDLE_771: &str = \"found\";\n",
    )
    .unwrap();

    for target in [".", "./", "./src/.."] {
        let idx_out = env
            .cmd_in(&root)
            .env("ZRG_WATCH", "0")
            .args([
                "--sort",
                "path",
                "-g",
                "src/**",
                "NEW_GLOB_NEEDLE_771",
                target,
            ])
            .output()
            .unwrap();
        let raw_out = env
            .cmd_in(&root)
            .env("ZRG_WATCH", "0")
            .args([
                "--no-index",
                "--sort",
                "path",
                "-g",
                "src/**",
                "NEW_GLOB_NEEDLE_771",
                target,
            ])
            .output()
            .unwrap();
        assert_eq!(
            idx_out.status.code(),
            Some(0),
            "indexed search missed new file on target={target}"
        );
        assert_eq!(
            idx_out.stdout, raw_out.stdout,
            "parity mismatch on target={target}"
        );
    }
}

/// Regression for 4-shard parallel merge, batched streaming incremental updates, and watcher
/// self-healing after a directory topology change (`mkdir`).
#[cfg(unix)]
#[test]
fn sharded_incremental_parity_and_watcher_folder_self_heal() {
    let env = TestEnv::new("zrg_r3_sharded_inc_heal");
    let root = env.path("repo");
    fs::create_dir_all(root.join("pkg/a")).unwrap();
    fs::create_dir_all(root.join("pkg/b")).unwrap();
    for i in 0..40usize {
        fs::write(
            root.join(format!("pkg/a/f{i:02}.rs")),
            format!("pub const TOK_{i}: usize = {i}; // SHARED_ALPHA_99\n"),
        )
        .unwrap();
    }
    // Multi-chunk file (> 64 KiB) to exercise multi-chunk shard offsets across both full and incremental builds.
    let mut big = "FIRST_CHUNK_NEEDLE_441\n".to_owned();
    big.push_str(&"padding_line_0123456789abcdef\n".repeat(3_000));
    big.push_str("LAST_CHUNK_NEEDLE_442\n");
    fs::write(root.join("pkg/b/large.rs"), &big).unwrap();

    assert!(
        env.cmd_in(&root)
            .env("ZRG_WATCH", "0")
            .args(["--zrg-warm", "."])
            .output()
            .unwrap()
            .status
            .success()
    );

    // Modify multi-chunk file, modify small files, add one, delete one -> triggers incremental write.
    let mut big2 =
        big.replace("FIRST_CHUNK_NEEDLE_441", "FIRST_CHUNK_REPLACED_881");
    big2.push_str("TAIL_DELTA_NEEDLE_882\n");
    fs::write(root.join("pkg/b/large.rs"), &big2).unwrap();
    fs::write(
        root.join("pkg/a/f05.rs"),
        "pub const UPDATED_FIVE: usize = 555;\n",
    )
    .unwrap();
    fs::write(
        root.join("pkg/a/added_new.rs"),
        "pub const ADDED_NEW_883: usize = 1;\n",
    )
    .unwrap();
    fs::remove_file(root.join("pkg/a/f06.rs")).unwrap();
    assert!(
        env.cmd_in(&root)
            .env("ZRG_WATCH", "0")
            .args(["--zrg-warm", "."])
            .output()
            .unwrap()
            .status
            .success()
    );

    for pat in [
        "FIRST_CHUNK_NEEDLE_441",
        "FIRST_CHUNK_REPLACED_881",
        "LAST_CHUNK_NEEDLE_442",
        "TAIL_DELTA_NEEDLE_882",
        "UPDATED_FIVE",
        "ADDED_NEW_883",
        "TOK_06",
        "SHARED_ALPHA_99",
    ] {
        let idx_out = env
            .cmd_in(&root)
            .env("ZRG_WATCH", "0")
            .args(["--sort", "path", pat, "."])
            .output()
            .unwrap();
        let raw_out = env
            .cmd_in(&root)
            .env("ZRG_WATCH", "0")
            .args(["--no-index", "--sort", "path", pat, "."])
            .output()
            .unwrap();
        assert_eq!(
            (idx_out.status.code(), &idx_out.stdout),
            (raw_out.status.code(), &raw_out.stdout),
            "incremental mismatch on {pat}"
        );
    }

    #[cfg(target_os = "linux")]
    {
        // Warm with watcher enabled, then create a new directory to invalidate the watcher and record stale `.wfail`.
        assert!(
            env.cmd_in(&root)
                .env("ZRG_WATCH", "1")
                .env("ZRG_WATCH_IDLE_SECS", "15")
                .args(["--zrg-warm", "."])
                .output()
                .unwrap()
                .status
                .success()
        );
        let _ = env
            .cmd_in(&root)
            .env("ZRG_WATCH", "1")
            .env("ZRG_WATCH_IDLE_SECS", "15")
            .args(["SHARED_ALPHA_99", "."])
            .output()
            .unwrap();
        fs::create_dir_all(root.join("pkg/new_subdir")).unwrap();
        fs::write(
            root.join("pkg/new_subdir/healed.rs"),
            "pub const HEALED_DIR_909: usize = 9;\n",
        )
        .unwrap();

        // First search triggers respawn attempt -> sees untracked `new_subdir` -> writes stale `.wfail`.
        for _ in 0..3 {
            let out = env
                .cmd_in(&root)
                .env("ZRG_WATCH", "1")
                .env("ZRG_WATCH_IDLE_SECS", "15")
                .args(["HEALED_DIR_909", "."])
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(0));
            std::thread::sleep(std::time::Duration::from_millis(60));
        }

        // Backdate `.zidx` mtime past the 30s cooldown so the next query triggers background self-healing rebuild.
        let past =
            std::time::SystemTime::now() - std::time::Duration::from_secs(60);
        for ent in fs::read_dir(&env.cache).unwrap().flatten() {
            if ent.path().extension().is_some_and(|e| e == "zidx")
                && let Ok(f) =
                    fs::OpenOptions::new().write(true).open(ent.path())
            {
                let _ = f.set_times(fs::FileTimes::new().set_modified(past));
            }
        }
        let _ = env
            .cmd_in(&root)
            .env("ZRG_WATCH", "1")
            .env("ZRG_WATCH_IDLE_SECS", "15")
            .args(["HEALED_DIR_909", "."])
            .output()
            .unwrap();

        let mut healed = false;
        for _ in 0..40 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let _ = env
                .cmd_in(&root)
                .env("ZRG_WATCH", "1")
                .env("ZRG_WATCH_IDLE_SECS", "15")
                .args(["HEALED_DIR_909", "."])
                .output()
                .unwrap();
            let st = String::from_utf8_lossy(
                &env.cmd_in(&root)
                    .env("ZRG_WATCH", "1")
                    .args(["--zrg-status", "."])
                    .output()
                    .unwrap()
                    .stdout,
            )
            .into_owned();
            if st.contains("Active ephemeral OS watchers: 1") {
                healed = true;
                break;
            }
        }
        let _ = env
            .cmd_in(&root)
            .args(["--zrg-watch-internal", "--stop-all"])
            .output();
        assert!(
            healed,
            "watcher did not self-heal after directory creation + cooldown"
        );
    }
}

/// Commits, branch switches, and config edits in a repository or an enclosing one keep its index
/// in use, while an edit to an enclosing repository's `info/exclude` still takes effect.
#[cfg(unix)]
#[test]
fn git_activity_keeps_index_and_ancestor_excludes_apply() {
    let env = TestEnv::new("zrg_git_activity_index");
    let (outer, inner) = (env.path("outer"), env.path("outer/inner"));
    for repo in [&outer, &inner] {
        init_git_stub(repo);
        write_tree(repo, &[("keep.txt", "GITACT_1\n")]);
        for i in 0..6 {
            write_tree(repo, &[(&format!("d{i}/other.txt"), "none\n")]);
        }
        assert!(env.run_in(repo, &["--zrg-warm", "."]).status.success());
        assert_indexed(&env, repo, &["-l", "GITACT_1"]);
    }
    fs::write(outer.join(".git/index.lock"), "").unwrap();
    fs::write(inner.join(".git/HEAD"), "ref: refs/heads/topic-branch\n")
        .unwrap();
    fs::write(inner.join(".git/config"), "[branch \"t\"]\n\tremote = o\n")
        .unwrap();
    for repo in [&outer, &inner] {
        assert_indexed(&env, repo, &["-l", "GITACT_1"]);
    }

    init_git_stub(&env.home);
    let plain = env.home.join("a/b");
    write_tree(
        &plain,
        &[("keep.txt", "ANCEXCL_1\n"), ("hidden.txt", "ANCEXCL_1\n")],
    );
    for i in 0..12 {
        write_tree(&plain, &[(&format!("d{i}/other.txt"), "none\n")]);
    }
    assert!(env.run_in(&plain, &["--zrg-warm", "."]).status.success());
    let args = ["-l", "--sort", "path", "ANCEXCL_1"];
    assert_indexed(&env, &plain, &args);
    assert_eq!(env.index_parity_in(&plain, &args), "hidden.txt\nkeep.txt\n");
    fs::write(env.home.join(".git/info/exclude"), "hidden.txt\n").unwrap();
    assert_eq!(env.index_parity_in(&plain, &args), "keep.txt\n");
}

/// A plain folder inside a repository takes its `includeIf` excludes from that repository, so a
/// branch switch there, or an edit to the excludes file it selects, must retire the folder's index.
/// The same holds for the shared `info/exclude` of a linked worktree, of a bare repository too.
#[cfg(unix)]
#[test]
fn enclosing_repo_include_if_and_worktree_excludes_apply() {
    let env = TestEnv::new("zrg_enclosing_repo_rules");
    let args = ["-l", "--sort", "path", "ENCL_1"];
    let warm_tree = |root: &std::path::Path| {
        write_tree(root, &[("a.txt", "ENCL_1\n"), ("b.txt", "ENCL_1\n")]);
        for i in 0..12 {
            write_tree(root, &[(&format!("d{i}/other.txt"), "none\n")]);
        }
        assert!(env.run_in(root, &["--zrg-warm", "."]).status.success());
        assert_indexed(&env, root, &args);
        assert_eq!(env.index_parity_in(root, &args), "a.txt\nb.txt\n");
    };

    init_git_stub(&env.home);
    fs::write(env.home.join("topic_excludes"), "a.txt\n").unwrap();
    fs::write(
        env.home.join("topic.cfg"),
        "[core]\n\texcludesFile = ~/topic_excludes\n",
    )
    .unwrap();
    fs::write(
        env.home.join(".gitconfig"),
        "[includeIf \"onbranch:topic\"]\n\tpath = ~/topic.cfg\n",
    )
    .unwrap();
    let plain = env.home.join("p/q");
    warm_tree(&plain);
    let head = env.home.join(".git/HEAD");
    fs::write(&head, "ref: refs/heads/topic\n").unwrap();
    assert_eq!(env.index_parity_in(&plain, &args), "b.txt\n");
    fs::write(env.home.join("topic_excludes"), "a.txt\nb.txt\n").unwrap();
    assert_eq!(env.index_parity_in(&plain, &args), "");
    // Anchored rules follow the working directory, which the folder's shared index cannot.
    fs::write(env.home.join("topic_excludes"), "/d0/other.txt\n").unwrap();
    assert!(env.run_in(&plain, &["--zrg-warm", "."]).status.success());
    let sub = env.run_in(&plain.join("d0"), &["-l", "none"]);
    assert_eq!(String::from_utf8_lossy(&sub.stdout), "other.txt\n");
    fs::write(&head, "ref: refs/heads/main\n").unwrap();
    assert_eq!(env.index_parity_in(&plain, &args), "a.txt\nb.txt\n");

    let (main, wt) = (env.path("main"), env.path("wt"));
    init_git_stub(&main);
    let wt_git = main.join(".git/worktrees/wt");
    write_tree(
        &wt_git,
        &[
            ("HEAD", "ref: refs/heads/side\n"),
            ("commondir", "../..\n"),
            ("gitdir", &format!("{}\n", wt.join(".git").display())),
        ],
    );
    write_tree(&wt, &[(".git", &format!("gitdir: {}\n", wt_git.display()))]);
    // Deep enough that the folder is indexed on its own rather than as part of the worktree.
    let deep = wt.join("1/2/3/4/5/6/7/8/9/10");
    warm_tree(&deep);
    write_tree(&main, &[(".git/info/exclude", "a.txt\n")]);
    assert_eq!(env.index_parity_in(&deep, &args), "b.txt\n");

    // A worktree of a bare repository, whose shared directory is not named `.git`.
    let (bare, bare_wt) = (env.path("proj.git"), env.path("bare_wt"));
    let bare_wt_git = bare.join("worktrees/bare_wt");
    write_tree(&bare, &[("HEAD", "ref: refs/heads/main\n")]);
    write_tree(
        &bare_wt_git,
        &[
            ("HEAD", "ref: refs/heads/side\n"),
            ("commondir", "../..\n"),
            ("gitdir", &format!("{}\n", bare_wt.join(".git").display())),
        ],
    );
    write_tree(
        &bare_wt,
        &[(".git", &format!("gitdir: {}\n", bare_wt_git.display()))],
    );
    warm_tree(&bare_wt);
    write_tree(&bare, &[("info/exclude", "a.txt\n")]);
    assert_eq!(env.index_parity_in(&bare_wt, &args), "b.txt\n");
    fs::write(env.home.join("topic_excludes"), "b.txt\n").unwrap();
    fs::write(bare_wt_git.join("HEAD"), "ref: refs/heads/topic\n").unwrap();
    assert_eq!(env.index_parity_in(&bare_wt, &args), "");
}

/// An include glob naming a directory also admits the hidden directories below it, in every
/// `--files` order.
#[cfg(unix)]
#[test]
fn sorted_files_keep_hidden_dirs_admitted_by_glob() {
    let env = TestEnv::new("zrg_sorted_files_hidden_glob");
    let root = env.path("repo");
    init_git_stub(&root);
    write_tree(
        &root,
        &[("d/a.txt", "x\n"), ("d/.h/b.txt", "x\n"), (".top/c.txt", "x\n")],
    );
    for i in 0..12 {
        write_tree(&root, &[(&format!("e{i}/other.txt"), "none\n")]);
    }
    assert!(env.run_in(&root, &["--zrg-warm", "."]).status.success());
    for sort in [
        "--sort=path",
        "--sortr=path",
        "--sort=modified",
        "--sortr=modified",
        "--sort=accessed",
    ] {
        let listed =
            env.index_parity_in(&root, &["--files", sort, "-g", "d/**"]);
        assert!(listed.contains("d/.h/b.txt"), "{sort}: {listed}");
        env.index_parity_in(&root, &["--files", sort]);
    }
}

/// Regression: when file `a` shrinks by 1 chunk and later file `c` grows by 1 chunk (keeping
/// `total_chunks == old_total_chunks`), untouched middle file `b` shifts its chunk id down by 1.
/// `IncrementalMerger::is_unchanged` must NOT mistake `c`'s new chunk at `b`'s old chunk id for an
/// unchanged posting (which would silently drop `b` from both sparse and bitmap postings).
#[cfg(unix)]
#[test]
fn equal_chunk_count_shrink_shift_grow_keeps_shifted_middle_file() {
    let env = TestEnv::new("zrg_shrink_shift_grow");
    let root = env.path("repo");
    for sub in ["sub_a", "sub_b", "sub_c", "sub_z"] {
        fs::create_dir_all(root.join(sub)).unwrap();
    }
    let chunk_pad = "0123456789abcdef0123456789abcdef\n".repeat(1_240); // ~40 KiB -> 2x = ~80 KiB = 2 chunks!

    // sub_a/a.txt: 2 chunks (cids 0, 1), no SHIFT_NEEDLE
    fs::write(root.join("sub_a/a.txt"), format!("{chunk_pad}{chunk_pad}"))
        .unwrap();
    // sub_b/b.txt: 1 chunk (cid 2), untouched folder + untouched file!
    fs::write(root.join("sub_b/b.txt"), "SHIFT_NEEDLE_771\nDENSE_TOK_772\n")
        .unwrap();
    // sub_c/c.txt: 1 chunk (cid 3), no SHIFT_NEEDLE initially
    fs::write(root.join("sub_c/c.txt"), "initial_c\n").unwrap();
    for i in 0..80 {
        fs::write(
            root.join(format!("sub_z/z_{i:02}.txt")),
            format!("DENSE_TOK_772 tail_{i}\n{chunk_pad}{chunk_pad}"),
        )
        .unwrap();
    }

    assert!(
        env.cmd_in(&root)
            .env("ZRG_WATCH", "0")
            .args(["--zrg-warm", "."])
            .output()
            .unwrap()
            .status
            .success()
    );

    // Shrink sub_a/a.txt (2 -> 1 chunk, cid 0), leave sub_b/b.txt untouched (shifts cid 2 -> 1!),
    // grow sub_c/c.txt (1 -> 2 chunks, cids 2, 3) with SHIFT_NEEDLE_771 & DENSE_TOK_772 in chunk 0 (cid 2)!
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(root.join("sub_a/a.txt"), "shrunk_a\n").unwrap();
    fs::write(
        root.join("sub_c/c.txt"),
        format!("SHIFT_NEEDLE_771\nDENSE_TOK_772\n{chunk_pad}{chunk_pad}"),
    )
    .unwrap();
    assert!(
        env.cmd_in(&root)
            .env("ZRG_WATCH", "0")
            .args(["--zrg-warm", "."])
            .output()
            .unwrap()
            .status
            .success()
    );

    for pat in ["SHIFT_NEEDLE_771", "DENSE_TOK_772"] {
        let idx_out =
            assert_indexed(&env, &root, &["-l", "--sort", "path", pat, "."]);
        let raw_out = env
            .cmd_in(&root)
            .env("ZRG_WATCH", "0")
            .args(["--no-index", "-l", "--sort", "path", pat, "."])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&idx_out.stdout),
            String::from_utf8_lossy(&raw_out.stdout),
            "shifted middle file dropped for {pat}"
        );
    }
}

/// A trigram in at least half of 512+ chunks keeps its table entry but loses its posting list.
/// Searches through it must still match a cold walk after a full build and after incremental ones
/// that push another trigram over the line, copy postings verbatim, and shrink below 512 chunks.
#[cfg(unix)]
#[test]
fn elided_stop_trigrams_stay_sound_across_full_and_incremental_builds() {
    let env = TestEnv::new("zidx_stop_trigrams");
    let repo = env.path("repo");
    init_git_stub(&repo);
    // One file per folder makes one chunk per folder. Old mtimes keep files out of always-scan.
    let write = |i: usize, extra: &str| {
        let path = repo.join(format!("d{i:03}/f.txt"));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let common = if i < 5 { "" } else { "the thing being indexed" };
        fs::write(&path, format!("{common} {i}\n{extra}\n")).unwrap();
        set_mtime(&path, 1_700_000_000 + i as u64);
    };
    let marker = |i: usize, below: usize| if i < below { "qzj" } else { "" };
    for i in 0..640 {
        write(i, marker(i, 288));
    }
    write(321, "the vexing wombat morning");

    let check = |stage: &str| {
        for args in [
            &["-n", "the vexing wombat morning"][..],
            &["-n", "the fencing heron evening"],
            &["-n", "vexing wombat|fencing heron"],
            &["-l", "the"],
            &["-c", "ing"],
            &["-l", "qzj"],
            &["-l", "wombat|the thing being"],
            &["-l", "the thing zxqabsent"],
            &["-l", "-g", "d3*/**", "the"],
            &["-l", "BOM_FILE_TOKEN"],
        ] {
            let args = [&["--sort", "path"], args].concat();
            let hits = env.index_parity_in(&repo, &args);
            assert_eq!(
                hits.is_empty(),
                args.iter().any(|a| a.contains("zxqabsent"))
                    || (stage == "full" && args[3].starts_with("the fencing"))
                    || (stage != "identity" && args[3].starts_with("BOM_")),
                "{stage} {args:?}: {hits}"
            );
        }
        assert_indexed(&env, &repo, &["--index", "vexing wombat morning"]);
    };

    let full = warm(&env, &repo);
    assert_eq!(full.num_chunks(), 640);
    // A full build stores the real count; an incremental one can only store the upper bound.
    assert_eq!(full.tri(b"the"), Some([0, RawZidx::ELIDED, 635, 0]));
    assert_ne!(full.tri(b"qzj").unwrap()[1], RawZidx::ELIDED);
    assert_eq!(full.tri(b"wom").unwrap()[2], 1);
    assert_eq!(full.tri(b"zxq"), None);
    check("full");

    for i in 288..360 {
        write(i, marker(i, 360));
    }
    write(640, "the vexing wombat morning\nthe fencing heron evening");
    let grown = warm(&env, &repo);
    assert_eq!(grown.num_chunks(), 641);
    assert_eq!(grown.tri(b"the"), Some([0, RawZidx::ELIDED, 641, 0]));
    assert_eq!(grown.tri(b"qzj"), Some([0, RawZidx::ELIDED, 360, 0]));
    check("grown");

    for i in 100..300 {
        fs::remove_dir_all(repo.join(format!("d{i:03}"))).unwrap();
    }
    let shrunk = warm(&env, &repo);
    assert_eq!(shrunk.num_chunks(), 441);
    for tri in [b"the", b"qzj"] {
        assert_eq!(shrunk.tri(tri), Some([0, RawZidx::ELIDED, 441, 0]));
    }
    check("shrunk");

    // A BOM file is always scanned and owns no chunk, so every old posting is copied verbatim.
    fs::write(repo.join("d000/bom.txt"), "\u{feff}BOM_FILE_TOKEN\n").unwrap();
    let identity = warm(&env, &repo);
    assert_eq!(identity.num_chunks(), 441);
    assert_eq!(identity.files_flagged(RawZidx::FILE_ALWAYS_SCAN), 1);
    assert_eq!(identity.tri(b"the"), shrunk.tri(b"the"));
    check("identity");
}

/// A file with more than 40,000 distinct trigrams in one chunk is scanned on every search instead
/// of indexed, and stays that way across incremental builds until its content changes.
#[cfg(unix)]
#[test]
fn high_entropy_bundle_is_scanned_instead_of_indexed() {
    let env = TestEnv::new("zidx_bundle_guard");
    let repo = env.path("repo");
    init_git_stub(&repo);
    for i in 0..80 {
        let path = repo.join(format!("src/f{i:02}.rs"));
        write_tree(&repo, &[(&format!("src/f{i:02}.rs"), "fn plain() {}\n")]);
        set_mtime(&path, 1_700_000_000);
    }
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    let mut noise = |len: usize| -> String {
        std::iter::repeat_with(|| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            char::from(b'!' + (rng >> 32) as u8 % 94)
        })
        .take(len)
        .collect()
    };
    let bundle = repo.join("dist/bundle.min.js");
    let body = format!("{} BUNDLE_NEEDLE_551 {}\n", noise(90_000), noise(900));
    write_tree(&repo, &[("dist/bundle.min.js", &body)]);
    set_mtime(&bundle, 1_700_000_000);

    let check = |zidx: &RawZidx, scanned: usize, needle: &str| {
        assert_eq!(zidx.files_flagged(RawZidx::FILE_ALWAYS_SCAN), scanned);
        assert_eq!(zidx.has_flag(RawZidx::NO_ALWAYS_SCAN), scanned == 0);
        let hits = env.index_parity_in(&repo, &["-l", needle]);
        assert_eq!(hits, "dist/bundle.min.js\n");
        assert_eq!(env.index_parity_in(&repo, &["-l", "BUNDLE_ABSENT"]), "");
    };
    let full = warm(&env, &repo);
    check(&full, 1, "BUNDLE_NEEDLE_551");
    assert_eq!(full.tri(b"_55"), None);

    fs::write(repo.join("src/f00.rs"), "fn edited() {}\n").unwrap();
    set_mtime(&repo.join("src/f00.rs"), 1_700_000_001);
    check(&warm(&env, &repo), 1, "BUNDLE_NEEDLE_551");

    fs::write(&bundle, "var small = 'BUNDLE_NEEDLE_552';\n").unwrap();
    set_mtime(&bundle, 1_700_000_002);
    check(&warm(&env, &repo), 0, "BUNDLE_NEEDLE_552");
}

/// A file too fresh to trust when it was indexed is scanned on every search. Once its timestamp has
/// passed, the next build indexes it, even at a size where a scanned file could be a dense bundle.
#[cfg(unix)]
#[test]
fn racy_big_file_is_indexed_once_its_timestamp_has_passed() {
    let env = TestEnv::new("zidx_racy_big");
    let repo = env.path("repo");
    init_git_stub(&repo);
    for i in 0..80 {
        let rel = format!("src/f{i:02}.rs");
        write_tree(&repo, &[(&rel, "fn plain() {}\n")]);
        set_mtime(&repo.join(&rel), 1_700_000_000);
    }
    let body = "fn ordinary_source_line() {}\n".repeat(1_800);
    assert!(body.len() > 50_000);
    let big = repo.join("src/big.rs");
    fs::write(&big, format!("{body}fn RACY_BIG_NEEDLE() {{}}\n")).unwrap();
    // A timestamp slightly in the future is racy no matter how fast the first build runs.
    let fresh_until = UNIX_EPOCH.elapsed().unwrap().as_secs() + 4;
    set_mtime(&big, fresh_until);

    let check = |zidx: &RawZidx, scanned: usize| {
        assert_eq!(zidx.files_flagged(RawZidx::FILE_ALWAYS_SCAN), scanned);
        assert_eq!(zidx.has_flag(RawZidx::NO_ALWAYS_SCAN), scanned == 0);
        let hits = env.index_parity_in(&repo, &["-l", "RACY_BIG_NEEDLE"]);
        assert_eq!(hits, "src/big.rs\n");
    };
    check(&warm(&env, &repo), 1);

    let trusted_at = UNIX_EPOCH + Duration::from_secs(fresh_until + 1);
    while let Ok(left) = trusted_at.duration_since(SystemTime::now()) {
        std::thread::sleep(left + Duration::from_millis(20));
    }
    fs::write(repo.join("src/f00.rs"), "fn edited() {}\n").unwrap();
    set_mtime(&repo.join("src/f00.rs"), 1_700_000_001);
    check(&warm(&env, &repo), 0);
}

/// A few hard-linked files leave the watcher in use, and an edit through a link outside the
/// repository, which raises no event in any watched folder, still shows up at once.
#[cfg(target_os = "linux")]
#[test]
fn edits_through_external_hard_links_are_never_missed() {
    let env = TestEnv::new("zidx_hard_links");
    let (repo, outside) = (env.path("repo"), env.path("outside"));
    init_git_stub(&repo);
    fs::create_dir_all(&outside).unwrap();
    for i in 0..300 {
        let rel = format!("many/f{i:03}.txt");
        write_tree(&repo, &[(&rel, "LINK_TOKEN_PLAIN\n")]);
        set_mtime(&repo.join(&rel), 1_700_000_000);
    }
    write_tree(
        &repo,
        &[("src/ext.txt", "LINK_TOKEN_OLD\n"), ("src/a.txt", "LINK_PAIR\n")],
    );
    for rel in ["src/ext.txt", "src/a.txt"] {
        set_mtime(&repo.join(rel), 1_700_000_000);
    }
    let ext = outside.join("ext.txt");
    fs::hard_link(repo.join("src/ext.txt"), &ext).unwrap();
    fs::hard_link(repo.join("src/a.txt"), repo.join("src/b.txt")).unwrap();

    let watched = |args: &[&str]| {
        env.cmd_in(&repo)
            .env("ZRG_WATCH", "1")
            .env("ZRG_WATCH_IDLE_SECS", "20")
            .args(args)
            .output()
            .unwrap()
    };
    assert!(watched(&["--zrg-warm", "."]).status.success());
    let active = (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(20));
        String::from_utf8_lossy(&watched(&["--zrg-status", "."]).stdout)
            .contains("Active ephemeral OS watchers: 1")
    });
    assert!(active, "the watcher refused a repository with hard links");
    let zidx = RawZidx::read(&env.cache);
    assert!(!zidx.has_flag(RawZidx::NO_MULTI_HARDLINK));
    assert!(zidx.has_flag(RawZidx::BOUNDED_HARDLINKS));
    assert_eq!(zidx.files_flagged(RawZidx::FILE_MULTI_HARDLINK), 3);

    let check = |token: &str, want: &str| {
        for args in [
            &["-l", "--sort", "path", token][..],
            &["--files", "--sort", "modified"],
        ] {
            let warm = watched(args);
            let cold = env.run_in(&repo, &[&["--no-index"], args].concat());
            assert_eq!(
                (warm.status.code(), String::from_utf8_lossy(&warm.stdout)),
                (cold.status.code(), String::from_utf8_lossy(&cold.stdout)),
                "{args:?}"
            );
            if args[0] == "-l" {
                assert_eq!(String::from_utf8_lossy(&warm.stdout), want);
            }
        }
        let strip_elapsed = |raw: &[u8]| -> Vec<String> {
            String::from_utf8_lossy(raw)
                .lines()
                .map(|line| {
                    let mut v: serde_json::Value =
                        serde_json::from_str(line).unwrap();
                    if let Some(d) = v.get_mut("data") {
                        if let Some(el) = d.get_mut("elapsed_total") {
                            *el = serde_json::Value::Null;
                        }
                        if let Some(st) = d.get_mut("stats")
                            && let Some(el) = st.get_mut("elapsed")
                        {
                            *el = serde_json::Value::Null;
                        }
                    }
                    v.to_string()
                })
                .collect()
        };
        let j_args = ["--json", "--hidden", "--sort", "path", token];
        let warm_j = watched(&j_args);
        let cold_j = env.run_in(
            &repo,
            &["--no-index", "--json", "--hidden", "--sort", "path", token],
        );
        assert_eq!(
            (warm_j.status.code(), strip_elapsed(&warm_j.stdout)),
            (cold_j.status.code(), strip_elapsed(&cold_j.stdout)),
            "json+hidden watcher_clean parity for {token}"
        );
    };
    check("LINK_TOKEN_OLD", "src/ext.txt\n");
    check("LINK_PAIR", "src/a.txt\nsrc/b.txt\n");

    fs::write(&ext, "LINK_TOKEN_NEW, edited from outside\n").unwrap();
    check("LINK_TOKEN_NEW", "src/ext.txt\n");
    check("LINK_TOKEN_OLD", "");
    fs::write(repo.join("src/a.txt"), "LINK_TWIN\n").unwrap();
    check("LINK_TWIN", "src/a.txt\nsrc/b.txt\n");
    // A file that gains its first extra hard link after indexing inside a watched folder is still
    // treated as outdated and kept in parity with `--no-index`.
    fs::write(repo.join("src/solo.txt"), "POST_HL_BEFORE\n").unwrap();
    let _ = env.run_in(&repo, &["--zrg-watch-internal", "--stop-all"]);
    assert!(watched(&["--zrg-warm", "."]).status.success());
    fs::hard_link(repo.join("src/solo.txt"), repo.join("src/solo_hl.txt"))
        .unwrap();
    fs::write(repo.join("src/solo_hl.txt"), "POST_HL_AFTER\n").unwrap();
    check("POST_HL_AFTER", "src/solo.txt\nsrc/solo_hl.txt\n");
    check("POST_HL_BEFORE", "");
    fs::remove_file(repo.join("src/solo.txt")).unwrap();
    fs::remove_file(repo.join("src/solo_hl.txt")).unwrap();
    let _ = env.run_in(&repo, &["--zrg-watch-internal", "--stop-all"]);

    // The flags follow the link counts through incremental builds.
    fs::remove_file(&ext).unwrap();
    fs::remove_file(repo.join("src/b.txt")).unwrap();
    let none = warm(&env, &repo);
    assert_eq!(none.files_flagged(RawZidx::FILE_MULTI_HARDLINK), 0);
    assert!(none.has_flag(RawZidx::NO_MULTI_HARDLINK));
    assert!(none.has_flag(RawZidx::BOUNDED_HARDLINKS));
    for i in 0..257 {
        let name = format!("f{i:03}.txt");
        fs::hard_link(repo.join("many").join(&name), outside.join(&name))
            .unwrap();
    }
    let many = warm(&env, &repo);
    assert_eq!(many.files_flagged(RawZidx::FILE_MULTI_HARDLINK), 257);
    assert!(!many.has_flag(RawZidx::NO_MULTI_HARDLINK));
    assert!(!many.has_flag(RawZidx::BOUNDED_HARDLINKS));
    check("LINK_TWIN", "src/a.txt\n");
}

/// Creating a new cross-directory hard link inside a watched repo (or moving one in) and editing
/// through the new link never returns stale results for the original path.
#[cfg(target_os = "linux")]
#[test]
fn watched_query_catches_new_cross_dir_in_repo_hardlink() {
    let env = TestEnv::new("zidx_new_in_repo_hl");
    let (repo, outside) = (env.path("repo"), env.path("outside"));
    init_git_stub(&repo);
    fs::create_dir_all(&outside).unwrap();
    write_tree(
        &repo,
        &[
            ("d3/f3.txt", "CROSS_HL_BEFORE\n"),
            ("d4/anchor.txt", "ANCHOR_OK\n"),
            ("d5/f5.txt", "MOVE_HL_BEFORE\n"),
        ],
    );
    for i in 0..24 {
        let rel = format!("fill/f{i:02}.txt");
        write_tree(&repo, &[(&rel, "FILLER_LINE\n")]);
        set_mtime(&repo.join(&rel), 1_700_000_000);
    }
    for rel in ["d3/f3.txt", "d4/anchor.txt", "d5/f5.txt"] {
        set_mtime(&repo.join(rel), 1_700_000_000);
    }
    std::thread::sleep(Duration::from_millis(20));

    let watched = |args: &[&str]| {
        env.cmd_in(&repo)
            .env("ZRG_WATCH", "1")
            .env("ZRG_WATCH_IDLE_SECS", "20")
            .args(args)
            .output()
            .unwrap()
    };
    let wait_watcher = || {
        let active = (0..100).any(|_| {
            std::thread::sleep(Duration::from_millis(20));
            String::from_utf8_lossy(&watched(&["--zrg-status", "."]).stdout)
                .contains("Active ephemeral OS watchers: 1")
        });
        assert!(active, "watcher did not attach");
    };
    assert!(watched(&["--zrg-warm", "."]).status.success());
    wait_watcher();
    assert!(RawZidx::read(&env.cache).has_flag(RawZidx::NO_MULTI_HARDLINK));

    let check_token = |token: &str, want: &str| {
        for args in [
            &["-l", "--sort", "path", token][..],
            &["--files", "--sort", "path"],
        ] {
            let warm = watched(args);
            let cold = env.run_in(&repo, &[&["--no-index"], args].concat());
            assert_eq!(
                (warm.status.code(), String::from_utf8_lossy(&warm.stdout)),
                (cold.status.code(), String::from_utf8_lossy(&cold.stdout)),
                "{args:?}"
            );
            if args[0] == "-l" {
                assert_eq!(String::from_utf8_lossy(&warm.stdout), want);
            }
        }
    };
    check_token("CROSS_HL_BEFORE", "d3/f3.txt\n");

    // IN_CREATE of a cross-dir hard link when HDR_FLAG_NO_MULTI_HARDLINK was set.
    fs::hard_link(repo.join("d3/f3.txt"), repo.join("d4/new.txt")).unwrap();
    fs::write(repo.join("d4/new.txt"), "CROSS_HL_AFTER\n").unwrap();
    check_token("CROSS_HL_AFTER", "d3/f3.txt\nd4/new.txt\n");
    check_token("CROSS_HL_BEFORE", "");

    // IN_MOVED_TO of a hard link into d4/ from outside the repo.
    let _ = env.run_in(&repo, &["--zrg-watch-internal", "--stop-all"]);
    assert!(watched(&["--zrg-warm", "."]).status.success());
    wait_watcher();
    let staged = outside.join("staged_hl.txt");
    fs::hard_link(repo.join("d5/f5.txt"), &staged).unwrap();
    fs::rename(&staged, repo.join("d4/moved_hl.txt")).unwrap();
    fs::write(repo.join("d4/moved_hl.txt"), "MOVE_HL_AFTER\n").unwrap();
    check_token("MOVE_HL_AFTER", "d4/moved_hl.txt\nd5/f5.txt\n");
    check_token("MOVE_HL_BEFORE", "");

    // Transient `link` + `write` + `unlink` before `drain_events` (file already ENOENT at stat).
    fs::remove_file(repo.join("d4/new.txt")).unwrap();
    fs::remove_file(repo.join("d4/moved_hl.txt")).unwrap();
    let _ = env.run_in(&repo, &["--zrg-watch-internal", "--stop-all"]);
    assert!(watched(&["--zrg-warm", "."]).status.success());
    wait_watcher();
    let transient = repo.join("d4/tmp_hl.txt");
    fs::hard_link(repo.join("d3/f3.txt"), &transient).unwrap();
    fs::write(&transient, "TRANSIENT_HL_AFTER_UNLINK\n").unwrap();
    fs::remove_file(&transient).unwrap();
    check_token("TRANSIENT_HL_AFTER_UNLINK", "d3/f3.txt\n");

    let _ = env.run_in(&repo, &["--zrg-watch-internal", "--stop-all"]);
}

/// Renaming/swapping an ancestor directory above the watched root changes the root `(st_dev, st_ino)`
/// without firing inotify on the watched subtree; Q, E, and F must detect the swap immediately.
#[cfg(target_os = "linux")]
#[test]
fn watched_query_detects_swapped_ancestor_directory() {
    let env = TestEnv::new("zidx_ancestor_swap");
    let parent_live = env.path("parent_live");
    let parent_old = env.path("parent_old");
    let parent_alt = env.path("parent_alt");
    let repo_live = parent_live.join("repo");
    let repo_alt = parent_alt.join("repo");
    init_git_stub(&repo_live);
    init_git_stub(&repo_alt);
    write_tree(&repo_live, &[("src/a.rs", "fn ANCESTOR_TREE_ALPHA() {}\n")]);
    write_tree(&repo_alt, &[("src/b.rs", "fn ANCESTOR_TREE_BETA() {}\n")]);
    set_mtime(&repo_live.join("src/a.rs"), 1_700_000_000);
    set_mtime(&repo_alt.join("src/b.rs"), 1_700_000_000);
    std::thread::sleep(Duration::from_millis(20));

    let watched = |args: &[&str]| {
        env.cmd_in(&repo_live)
            .env("ZRG_WATCH", "1")
            .env("ZRG_WATCH_IDLE_SECS", "20")
            .args(args)
            .output()
            .unwrap()
    };
    assert!(watched(&["--zrg-warm", "."]).status.success());
    let active = (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(20));
        String::from_utf8_lossy(&watched(&["--zrg-status", "."]).stdout)
            .contains("Active ephemeral OS watchers: 1")
    });
    assert!(active, "watcher did not attach");
    assert_eq!(
        String::from_utf8_lossy(
            &watched(&["-l", "ANCESTOR_TREE_ALPHA"]).stdout
        ),
        "src/a.rs\n"
    );

    // Swap the ancestor folder so `repo_live` now points to a different `(dev, ino)` tree.
    fs::rename(&parent_live, &parent_old).unwrap();
    fs::rename(&parent_alt, &parent_live).unwrap();

    for (args, want) in [
        (&["-l", "ANCESTOR_TREE_BETA"][..], "src/b.rs\n"),
        (&["-l", "ANCESTOR_TREE_ALPHA"][..], ""),
        (&["--files", "--sort", "path"][..], "src/b.rs\n"),
        (&["--stats", "-l", "ANCESTOR_TREE_BETA"][..], "src/b.rs\n"),
    ] {
        let warm = watched(args);
        let cold = env.run_in(&repo_live, &[&["--no-index"], args].concat());
        let warm_out = String::from_utf8_lossy(&warm.stdout);
        let cold_out = String::from_utf8_lossy(&cold.stdout);
        assert_eq!(
            (warm.status.code(), warm_out.lines().next()),
            (cold.status.code(), cold_out.lines().next()),
            "{args:?}: warm={warm_out:?} cold={cold_out:?}"
        );
        if !args.contains(&"--stats") {
            assert_eq!(warm_out, want, "{args:?}");
        } else {
            assert!(warm_out.starts_with(want), "{args:?}: {warm_out:?}");
        }
    }
    let _ = env.run_in(&repo_live, &["--zrg-watch-internal", "--stop-all"]);
}

/// Tight `chunk_upper >= total_chunks` holds across superchunks + alternating BOM / tiny / binary /
/// symlink files, and incremental builds reuse chunkless unchanged files while recovering racy ones.
#[cfg(unix)]
#[test]
fn chunk_upper_and_incremental_reused_no_chunks_parity() {
    use std::os::unix::fs::symlink;

    let env = TestEnv::new("zidx_chunk_upper_reuse");
    let repo = env.path("repo");
    init_git_stub(&repo);

    // Build 20 dirs x 100 files with alternating BOM, tiny (<3B), 0B, binary-NUL, and normal
    // files containing a stop trigram (`the`) so total_chunks >= 512 and superchunks + flushes mix.
    for d in 0..20usize {
        let dir = repo.join(format!("d{d:02}"));
        fs::create_dir_all(&dir).unwrap();
        for f in 0..100usize {
            let p = dir.join(format!("f{f:03}.txt"));
            match f % 10 {
                1 => fs::write(&p, "\u{feff}the BOM_MIX_TOKEN\n").unwrap(),
                3 => fs::write(&p, "x\n").unwrap(),
                5 => fs::write(&p, b"").unwrap(),
                7 => fs::write(&p, b"BIN\0MIX_NUL_PAYLOAD\n").unwrap(),
                _ => fs::write(
                    &p,
                    format!("the common stop phrase d{d:02} f{f:03}\n"),
                )
                .unwrap(),
            }
            set_mtime(&p, 1_700_000_000);
        }
    }
    let target = repo.join("sym_target.txt");
    fs::write(&target, "the SYMLINK_REUSE_NEEDLE\n").unwrap();
    set_mtime(&target, 1_700_000_000);

    let mix = repo.join("mix");
    fs::create_dir_all(&mix).unwrap();
    fs::write(mix.join("a_neighbor.txt"), "the NEIGHBOR_BEFORE\n").unwrap();
    fs::write(mix.join("b_bin.dat"), b"MIX\0BINARY_REUSE\n").unwrap();
    fs::write(mix.join("c_tiny.txt"), "y\n").unwrap();
    fs::write(mix.join("d_zero.txt"), b"").unwrap();
    symlink(&target, mix.join("e_link.txt")).unwrap();
    // High-entropy bundle >= 40_003 bytes stays ALWAYS_SCAN across incremental builds.
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    let bundle_body: String = std::iter::repeat_with(|| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        char::from(b'!' + (rng >> 32) as u8 % 94)
    })
    .take(50_000)
    .collect();
    fs::write(
        mix.join("f_bundle.min.js"),
        format!("{bundle_body} BUNDLE_REUSE_TOKEN\n"),
    )
    .unwrap();
    for name in [
        "a_neighbor.txt",
        "b_bin.dat",
        "c_tiny.txt",
        "d_zero.txt",
        "f_bundle.min.js",
    ] {
        set_mtime(&mix.join(name), 1_700_000_000);
    }
    std::thread::sleep(Duration::from_millis(20));

    // Write a freshly-timestamped small file right before warm #1 so it may enter racy ALWAYS_SCAN.
    fs::write(mix.join("g_small.rs"), "fn SMALL_RECOVERY_NEEDLE() {}\n")
        .unwrap();

    let full = warm(&env, &repo);
    assert!(full.num_chunks() >= 512, "chunks={}", full.num_chunks());
    assert_eq!(full.tri(b"the").map(|t| t[1]), Some(RawZidx::ELIDED));

    let check_all = |stage: &str| {
        for args in [
            &["-l", "--sort", "path", "the"][..],
            &["-l", "--sort", "path", "BOM_MIX_TOKEN"][..],
            &["-l", "--sort", "path", "BUNDLE_REUSE_TOKEN"][..],
            &["-l", "--sort", "path", "SMALL_RECOVERY_NEEDLE"][..],
            &["-l", "--sort", "path", "BINARY_REUSE"][..],
            &["-L", "-l", "--sort", "path", "SYMLINK_REUSE_NEEDLE"][..],
            &["--files", "--sort", "path"][..],
        ] {
            let hits = env.index_parity_in(&repo, args);
            if args.contains(&"BINARY_REUSE") {
                assert!(hits.is_empty(), "{stage} {args:?}: {hits}");
            } else {
                assert!(!hits.is_empty(), "{stage} {args:?}");
            }
        }
    };
    check_all("full");

    // Sleep past coarse VFS tick, then mutate neighbor to break the `mix/` superchunk and trigger
    // incremental `ReusedNoChunks` + racy small-file recovery.
    std::thread::sleep(Duration::from_millis(20));
    fs::write(mix.join("a_neighbor.txt"), "the NEIGHBOR_AFTER\n").unwrap();
    set_mtime(&mix.join("a_neighbor.txt"), 1_700_000_005);
    std::thread::sleep(Duration::from_millis(20));

    let inc = warm(&env, &repo);
    // 200 BOM files (20 dirs x 10) + 1 high-entropy bundle = 201 ALWAYS_SCAN; g_small.rs recovered.
    assert_eq!(inc.files_flagged(RawZidx::FILE_ALWAYS_SCAN), 201);
    check_all("incremental");
    assert_eq!(
        env.index_parity_in(
            &repo,
            &["-l", "--sort", "path", "NEIGHBOR_AFTER"]
        ),
        "mix/a_neighbor.txt\n"
    );
}

#[cfg(unix)]
#[test]
fn non_utf8_filename_telemetry_parity_and_heal() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let env = TestEnv::new("non_utf8_diag_and_heal");
    let repo = env.path("repo");
    init_git_stub(&repo);
    write_tree(
        &repo,
        &[
            ("src/alpha.rs", "pub const NONUTF8_PARITY_TOK: u32 = 1;\n"),
            ("src/beta.rs", "pub const OTHER_TOK: u32 = 2;\n"),
        ],
    );
    let bad_path = repo.join(OsStr::from_bytes(b"nonutf8_\xff.txt"));
    if fs::write(&bad_path, b"NONUTF8_PARITY_TOK in raw path\n").is_err() {
        // APFS on macOS rejects non-UTF-8 directory entries with `EILSEQ`.
        return;
    }

    assert!(
        env.run_in(&repo, &["--no-watch", "--zrg-warm", "."]).status.success()
    );
    let status_out = String::from_utf8_lossy(
        &env.run_in(&repo, &["--zrg-status", "."]).stdout,
    )
    .into_owned();
    assert!(
        status_out.contains("non_utf8_filename"),
        "expected non_utf8_filename in --zrg-status: {status_out}"
    );

    let _ = env.index_parity_in(
        &repo,
        &["-n", "--sort", "path", "NONUTF8_PARITY_TOK"],
    );
    let _ = env.index_parity_in(&repo, &["--files", "--sort", "path"]);

    let tel = env.path("tel_nonutf8");
    fs::create_dir_all(&tel).unwrap();
    let q = env
        .cmd_in(&repo)
        .env("ZRG_TELEMETRY", "1")
        .env("ZRG_TELEMETRY_DIR", &tel)
        .args(["-l", "NONUTF8_PARITY_TOK"])
        .output()
        .unwrap();
    assert!(q.status.success());
    let events = fs::read_to_string(tel.join("events.tsv")).unwrap();
    assert!(
        events.contains(":non_utf8_filename\t"),
        "expected :non_utf8_filename miss reason, got: {events}"
    );
    assert!(
        !events.contains(":cold_no_zidx\t"),
        "unexpected cold_no_zidx miss reason: {events}"
    );

    // Once the non-UTF-8 file is removed, `--index` heals immediately via `.err_dirs`.
    fs::remove_file(&bad_path).unwrap();
    let healed = assert_indexed(
        &env,
        &repo,
        &["--index", "-l", "--sort", "path", "NONUTF8_PARITY_TOK"],
    );
    assert_eq!(String::from_utf8_lossy(&healed.stdout), "src/alpha.rs\n");
}

#[cfg(unix)]
#[test]
fn scratch_git_skip_orphan_lock_sweep_and_bom_no_encoding_parity() {
    let env = TestEnv::new("scratch_skip_and_orphan_gc");
    let scratch_repo = env.path("scratch_git_repo");
    init_git_stub(&scratch_repo);
    let pad =
        "// scratch padding line for size floor verification\n".repeat(700);
    for i in 0..10 {
        write_tree(
            &scratch_repo,
            &[(
                &format!("src/mod_{i:02}.rs"),
                &format!("pub const SCRATCH_TOK_{i:02}: usize = {i};\n{pad}"),
            )],
        );
    }

    let default_cache = env.home.join(".cache/zrg/v2");
    for env_key in ["TMPDIR", "TEMP", "TMP"] {
        let out = env
            .cmd_in(&scratch_repo)
            .env_remove("ZRG_CACHE_DIR")
            .env("ZRG_WATCH", "1")
            .env("TMPDIR", "/nonexistent-scratch-a")
            .env("TEMP", "/nonexistent-scratch-b")
            .env("TMP", "/nonexistent-scratch-c")
            .env(env_key, env.dir.path())
            .args(["-l", "SCRATCH_TOK_03"])
            .output()
            .unwrap();
        assert!(out.status.success());
    }
    std::thread::sleep(Duration::from_millis(80));
    assert!(
        zidx_files(&default_cache).is_empty(),
        "scratch .git checkout must not auto-index into default cache"
    );

    // Explicit `--index` on a scratch checkout IS honored.
    let explicit = env
        .cmd_in(&scratch_repo)
        .env_remove("ZRG_CACHE_DIR")
        .env("ZRG_WATCH", "0")
        .env("TMPDIR", env.dir.path())
        .args(["--index", "-l", "SCRATCH_TOK_03"])
        .output()
        .unwrap();
    assert!(explicit.status.success());
    assert_eq!(zidx_files(&default_cache).len(), 1);

    // Orphaned `.lock` / `.err_dirs` / `.wlock` / `.wsock` without `.zidx` are swept by cache GC.
    let orphan_stem = "0123456789abcdef0123456789abcdef";
    let orphan_wstem = "fedcba9876543210fedcba9876543210";
    for name in [
        format!("{orphan_stem}.lock"),
        format!("{orphan_stem}.err_dirs"),
        format!("{orphan_wstem}.wlock"),
        format!("{orphan_wstem}.wsock"),
    ] {
        fs::write(env.cache.join(name), b"").unwrap();
    }
    let live_repo = env.path("live_repo");
    init_git_stub(&live_repo);
    write_tree(&live_repo, &[("lib.rs", "pub fn live_gc_probe() {}\n")]);
    assert!(
        env.run_in(&live_repo, &["--no-watch", "--zrg-warm", "."])
            .status
            .success()
    );
    for ext in ["lock", "err_dirs"] {
        assert!(
            !env.cache.join(format!("{orphan_stem}.{ext}")).exists(),
            "orphan .{ext} should be swept"
        );
    }
    for ext in ["wlock", "wsock"] {
        assert!(
            !env.cache.join(format!("{orphan_wstem}.{ext}")).exists(),
            "orphan .{ext} should be swept"
        );
    }

    // `-E none` UTF-8 BOM large file stays byte-identical on the parallel slicer.
    let bom_file = env.path("bom_large.log");
    let mut bom_bytes = b"\xEF\xBB\xBFfirst_bom_line BOM_NEEDLE_77\n".to_vec();
    bom_bytes.extend_from_slice(
        &b"ordinary filler line without match\n".repeat(20_000),
    );
    bom_bytes.extend_from_slice(b"tail_bom_line BOM_NEEDLE_77\n");
    fs::write(&bom_file, &bom_bytes).unwrap();
    let bom_s = bom_file.to_str().unwrap();
    let par = env.run_in(
        env.dir.path(),
        &["-E", "none", "-n", "-j4", "BOM_NEEDLE_77", bom_s],
    );
    let seq = env.run_in(
        env.dir.path(),
        &["-E", "none", "-n", "-j1", "BOM_NEEDLE_77", bom_s],
    );
    assert_eq!(
        (par.status.code(), &par.stdout),
        (seq.status.code(), &seq.stdout)
    );
}

#[cfg(feature = "pcre2")]
#[test]
fn pcre2_settled_index_trigram_planner_regressions() {
    let env = TestEnv::new("pcre2_settled_trigram_planner");
    let repo = env.path("repo");
    init_git_stub(&repo);
    let fixtures: &[(&str, &[u8])] = &[
        ("src/c1_multiline_class.txt", b"header line\ngamma\ndelta\nfooter\n"),
        ("src/c1_crlf_end.txt", b"begin;\r\nend;\r\n"),
        ("src/c2_shorthand_zero.txt", b"abdef\n"),
        ("src/c2_spaced_brace.txt", b"abbc\n"),
        ("src/c2_lookahead_quant.txt", b"abd\n"),
        ("src/c3_lone_end_quote.txt", b"abcxyz\n"),
        ("src/c3_quoted_then_lone.txt", b"a+bcxyz\n"),
        (
            "src/h1_inline_caseless_lookahead.txt",
            "xx ta\u{017f}K foo\n".as_bytes(),
        ),
        (
            "src/decoy.txt",
            b"decoy filler content without matching trigram sequences\n",
        ),
    ];
    fs::create_dir_all(repo.join("src")).unwrap();
    for &(rel, body) in fixtures {
        let p = repo.join(rel);
        fs::write(&p, body).unwrap();
        set_mtime(&p, 1_700_000_000);
    }

    #[cfg(unix)]
    {
        let raw = warm(&env, &repo);
        assert_eq!(
            raw.files_flagged(RawZidx::FILE_ALWAYS_SCAN),
            0,
            "settled fixtures must not be masked by ALWAYS_SCAN racy fallback"
        );
    }
    #[cfg(not(unix))]
    assert!(
        env.run_in(&repo, &["--no-watch", "--zrg-warm", "."]).status.success()
    );

    let cases: &[(&[&str], &str)] = &[
        // C1: multiline / CRLF classes containing \r or \n must not strip \r/\n from HIR classes.
        (
            &["-PU", "-l", "--sort", "path", "gamma(\\n| )delta"],
            "src/c1_multiline_class.txt\n",
        ),
        (
            &["-P", "--no-unicode", "-l", "--sort", "path", "end;\\s"],
            "src/c1_crlf_end.txt\n",
        ),
        (
            &["-PU", "--no-unicode", "-l", "--sort", "path", "gamma\\sdelta"],
            "src/c1_multiline_class.txt\n",
        ),
        (
            &["-PU", "-l", "--sort", "path", "(?-s)gamma[ \\n]delta"],
            "src/c1_multiline_class.txt\n",
        ),
        // C2: {,n} and whitespace { m, n } quantifiers (including quantified lookarounds).
        (
            &["-P", "-l", "--sort", "path", "abc{,3}def"],
            "src/c2_shorthand_zero.txt\n",
        ),
        (
            &["-P", "-l", "--sort", "path", "ab{ 1, 3 }c"],
            "src/c2_spaced_brace.txt\nsrc/c3_lone_end_quote.txt\n",
        ),
        (
            &["-P", "-l", "--sort", "path", "ab{ 2 }c"],
            "src/c2_spaced_brace.txt\n",
        ),
        (
            &["-P", "-l", "--sort", "path", "ab{ 1 , }c"],
            "src/c2_spaced_brace.txt\nsrc/c3_lone_end_quote.txt\n",
        ),
        (
            &["-P", "-l", "--sort", "path", "abd(?=ef){,2}"],
            "src/c2_lookahead_quant.txt\nsrc/c2_shorthand_zero.txt\n",
        ),
        (
            &["-P", "-l", "--sort", "path", "abd(?=ef){ 0, 2 }"],
            "src/c2_lookahead_quant.txt\nsrc/c2_shorthand_zero.txt\n",
        ),
        // C3: lone \E outside \Q...\E is ignored before quantifiers (d\E? == d?).
        (
            &["-P", "-l", "--sort", "path", "abcd\\E?xyz"],
            "src/c3_lone_end_quote.txt\n",
        ),
        (
            &["-P", "-l", "--sort", "path", "\\Qa+b\\Ecd\\E?xyz"],
            "src/c3_quoted_then_lone.txt\n",
        ),
        (
            &["-P", "-l", "--sort", "path", "abc(?=def)\\E?xyz"],
            "src/c3_lone_end_quote.txt\n",
        ),
        (
            &["-P", "-l", "--sort", "path", "abc(?=def)(?#noop)?xyz"],
            "src/c3_lone_end_quote.txt\n",
        ),
        // H1: inline (?i) inherited by saved lookaround clauses.
        (
            &["-P", "-l", "--sort", "path", "(?i)(?=.*task) *xx.*foo"],
            "src/h1_inline_caseless_lookahead.txt\n",
        ),
        (
            &["-P", "-l", "--sort", "path", "(?mi)(?=.*task) *xx.*foo"],
            "src/h1_inline_caseless_lookahead.txt\n",
        ),
        (
            &["-P", "-l", "--sort", "path", "(?=(?i).*task) *xx.*foo"],
            "src/h1_inline_caseless_lookahead.txt\n",
        ),
        (
            &["-P", "-l", "--sort", "path", "(?i)zzz|(?=.*task) *xx.*foo"],
            "src/h1_inline_caseless_lookahead.txt\n",
        ),
    ];

    for &(args, expected) in cases {
        let got = env.index_parity_in(&repo, args);
        assert_eq!(got, expected, "mismatch on {args:?}");
    }

    #[cfg(unix)]
    for selective_args in [
        &["--index", "-PU", "-l", "gamma(\\n| )delta"][..],
        &["--index", "-P", "-l", "abc{,3}def"][..],
        &["--index", "-P", "-l", "abcd\\E?xyz"][..],
        &["--index", "-P", "-l", "(?i)(?=.*task) *xx.*foo"][..],
    ] {
        let _ = assert_indexed(&env, &repo, selective_args);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn pseudo_fs_symlink_and_stuck_watcher_backoff() {
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    let env = TestEnv::new("pseudo_fs_and_watch_backoff");
    let repo = env.path("repo");
    init_git_stub(&repo);
    write_tree(
        &repo,
        &[(
            "src/normal.rs",
            "pub const NORMAL_REPO_TOK: &str = \"steady\";\n",
        )],
    );
    set_mtime(&repo.join("src/normal.rs"), 1_700_000_000);
    symlink("/proc/version", repo.join("proc_version")).unwrap();

    let _ = warm(&env, &repo);

    // `-L` on a 0-byte pseudo-FS symlink (`/proc/version`) matches `--no-index`, while default
    // non-follow excludes it.
    let follow_hits =
        env.index_parity_in(&repo, &["-L", "-l", "--sort", "path", "Linux"]);
    assert_eq!(follow_hits, "proc_version\n");
    let nofollow_hits =
        env.index_parity_in(&repo, &["-l", "--sort", "path", "Linux"]);
    assert!(nofollow_hits.is_empty(), "{nofollow_hits}");

    // Pseudo-FS roots themselves are never indexed.
    let proc_cache = env.path("proc_cache");
    fs::create_dir_all(&proc_cache).unwrap();
    let _ = env
        .cmd_in(Path::new("/proc"))
        .env("ZRG_CACHE_DIR", &proc_cache)
        .args(["--no-watch", "--zrg-warm", "/proc/sys"])
        .output()
        .unwrap();
    assert!(zidx_files(&proc_cache).is_empty());

    // Discover this build's watch stem, stop the live daemon, and replace `.wsock` with a
    // frozen listener that accepts connections without ever replying.
    assert!(
        env.cmd_in(&repo)
            .env("ZRG_WATCH", "1")
            .args(["--zrg-warm", "."])
            .output()
            .unwrap()
            .status
            .success()
    );
    let mut watch_stem = None;
    for _ in 0..100 {
        std::thread::sleep(Duration::from_millis(20));
        if let Some(stem) = fs::read_dir(&env.cache)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|ext| ext == "wsock"))
            .and_then(|p| {
                p.file_stem().map(|s| s.to_str().unwrap().to_owned())
            })
        {
            watch_stem = Some(stem);
            break;
        }
    }
    let watch_stem = watch_stem.expect("watcher socket did not appear");
    let _ = env
        .cmd_in(&repo)
        .args(["--zrg-watch-internal", "--stop-all"])
        .output();

    let cache_fd = File::open(&env.cache).unwrap();
    let via_fd = format!(
        "/dev/fd/{}/{watch_stem}.wsock",
        std::os::fd::AsRawFd::as_raw_fd(&cache_fd)
    );
    let listener = UnixListener::bind(via_fd).unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_bg = Arc::clone(&accepted);
    let parked = Arc::new(Mutex::new(Vec::new()));
    let parked_bg = Arc::clone(&parked);
    std::thread::spawn(move || {
        while let Ok((conn, _)) = listener.accept() {
            accepted_bg.fetch_add(1, Ordering::SeqCst);
            parked_bg.lock().unwrap().push(conn);
        }
    });

    // Query #1 times out once, writes `.wbackoff`, and still returns exact results.
    let q1 = env
        .cmd_in(&repo)
        .env("ZRG_WATCH", "1")
        .args(["-l", "NORMAL_REPO_TOK"])
        .output()
        .unwrap();
    assert!(q1.status.success());
    assert_eq!(q1.stdout, b"src/normal.rs\n");
    assert!(
        env.cache.join(format!("{watch_stem}.wbackoff")).exists(),
        "expected .wbackoff after stuck watcher timeout"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "first query should hit frozen .wsock once and skip status retry"
    );

    // Back-to-back queries within the 5s backoff window completely skip `.wsock`.
    for args in [&["-l", "NORMAL_REPO_TOK"][..], &["--files"][..]] {
        let q = env
            .cmd_in(&repo)
            .env("ZRG_WATCH", "1")
            .args(args)
            .output()
            .unwrap();
        assert!(q.status.success());
    }
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "subsequent queries during active .wbackoff must not connect to frozen .wsock"
    );
}

/// Deterministic `u64`-seeded simulation (`ZRG_SIM_SEED=<u64>` replayable):
/// interleaves file creates, content edits, deletions, `.gitignore` updates, and warm rebuilds,
/// asserting that indexed `zrg` matches the `--no-index` raw-walk oracle byte-for-byte on every step.
#[test]
fn worktree_and_concurrent_updates_match_no_index_oracle_across_seeded_schedules()
 {
    struct Rng(u64);
    impl Rng {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn pick(&mut self, n: usize) -> usize {
            (self.next_u64() as usize) % n
        }
    }

    let seeds: Vec<u64> = match std::env::var("ZRG_SIM_SEED") {
        Ok(s) => vec![s.parse::<u64>().expect("ZRG_SIM_SEED must be u64")],
        Err(_) => vec![0x900D_5EED_0001_1337, 0xCAFE_BABE_2026_1229],
    };

    let subdirs = ["src", "src/sub", "pkg", "gen"];
    let names = ["a.rs", "b.rs", "c.log", "d.txt"];
    let tokens = [
        "ALPHA_NEEDLE_TOK",
        "BETA_NEEDLE_TOK",
        "GAMMA_NEEDLE_TOK",
        "Error: timeout",
    ];

    for seed in seeds {
        let env = TestEnv::new(&format!("sim_{seed:x}"));
        let repo = env.path("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        for sub in subdirs {
            fs::create_dir_all(repo.join(sub)).unwrap();
        }
        write_tree(
            &repo,
            &[
                ("src/a.rs", "pub const K: &str = \"ALPHA_NEEDLE_TOK\";\n"),
                ("src/sub/b.rs", "pub fn run() { /* BETA_NEEDLE_TOK */ }\n"),
                ("pkg/c.log", "INFO boot\nError: timeout\n"),
                (".gitignore", "*.tmp\n"),
            ],
        );
        assert!(
            env.run_in(&repo, &["--zrg-warm", "."]).status.success(),
            "initial warm failed for seed {seed}"
        );

        let mut rng = Rng(seed.max(1));
        for step in 0..20usize {
            let op = rng.pick(5);
            match op {
                0 | 1 => {
                    let sub = subdirs[rng.pick(subdirs.len())];
                    let name = names[rng.pick(names.len())];
                    let tok = tokens[rng.pick(tokens.len())];
                    let body = format!(
                        "// step {step}\n{tok}\nline_{}\n",
                        rng.next_u64() % 97
                    );
                    fs::write(repo.join(sub).join(name), body).unwrap();
                }
                2 => {
                    let sub = subdirs[rng.pick(subdirs.len())];
                    let name = names[rng.pick(names.len())];
                    let _ = fs::remove_file(repo.join(sub).join(name));
                }
                3 => {
                    let rule = if step % 2 == 0 {
                        "*.tmp\n*.log\n"
                    } else {
                        "*.tmp\n"
                    };
                    fs::write(repo.join(".gitignore"), rule).unwrap();
                }
                _ => {
                    assert!(
                        env.run_in(&repo, &["--zrg-warm", "."])
                            .status
                            .success()
                    );
                }
            }

            let pat = tokens[step % tokens.len()];
            let got = env
                .run_in(&repo, &["--no-watch", "--sort", "path", "-n", pat]);
            let exp = env.run_in(
                &repo,
                &["--no-index", "--no-watch", "--sort", "path", "-n", pat],
            );
            assert_eq!(
                got.status.code(),
                exp.status.code(),
                "ZRG_SIM_SEED={seed} status mismatch at step {step} (op={op}, pat={pat})"
            );
            assert_eq!(
                got.stdout, exp.stdout,
                "ZRG_SIM_SEED={seed} output mismatch at step {step} (op={op}, pat={pat})"
            );

            let got_files = env
                .run_in(&repo, &["--no-watch", "--files", "--sort", "path"]);
            let exp_files = env.run_in(
                &repo,
                &["--no-index", "--no-watch", "--files", "--sort", "path"],
            );
            assert_eq!(
                got_files.stdout, exp_files.stdout,
                "ZRG_SIM_SEED={seed} --files mismatch at step {step} (op={op})"
            );
        }
    }
}

#[cfg(feature = "pcre2")]
#[test]
fn pcre2_comment_unbalanced_parens_never_hides_indexed_match() {
    let env = TestEnv::new("pcre2_comment_idx");
    let repo = env.path("repo");
    fs::create_dir_all(&repo).unwrap();
    init_git_stub(&repo);
    for i in 0..24 {
        fs::write(repo.join(format!("filler_{i:02}.txt")), "unrelatedalpha\n")
            .unwrap();
    }
    fs::write(repo.join("hit.txt"), "foo\n").unwrap();
    assert!(env.run_in(&repo, &["--zrg-warm", "."]).status.success());
    let pat = "(?#[)foo|(bar])bazqux";
    let got = env.run_in(&repo, &["--no-watch", "-P", "-l", pat]);
    let exp =
        env.run_in(&repo, &["--no-index", "--no-watch", "-P", "-l", pat]);
    assert_eq!(got.status.code(), Some(0), "{got:?}");
    assert_eq!(got.stdout, exp.stdout);
}

#[test]
fn deep_monorepo_ancestor_climb_hits_enclosing_index() {
    let env = TestEnv::new("deep_monorepo_climb");
    let repo = env.path("monorepo");
    let deep = repo.join("a/b/c/d/e/f/g/h/i/j/k/l");
    fs::create_dir_all(&deep).unwrap();
    init_git_stub(&repo);
    for idx in 0..16 {
        fs::write(
            repo.join(format!("filler_{idx:02}.rs")),
            "pub const FILLER: usize = 0;\n",
        )
        .unwrap();
    }
    fs::write(
        deep.join("leaf.rs"),
        "pub const DEEP_MONOREPO_NEEDLE: usize = 7;\n",
    )
    .unwrap();
    assert!(env.run_in(&repo, &["--zrg-warm", "."]).status.success());

    let got = env.run_in(&deep, &["--no-watch", "-l", "DEEP_MONOREPO_NEEDLE"]);
    let exp = env.run_in(
        &deep,
        &["--no-index", "--no-watch", "-l", "DEEP_MONOREPO_NEEDLE"],
    );
    assert_eq!(got.status.code(), Some(0));
    assert_eq!(got.stdout, exp.stdout);

    let status = env.run_in(&deep, &["--zrg-status"]);
    let status_txt = String::from_utf8_lossy(&status.stdout);
    assert!(
        status_txt.contains("DEEP_MONOREPO")
            || status_txt.contains("monorepo"),
        "expected 12-level ancestor climb to resolve enclosing monorepo index, got: {status_txt}"
    );

    // Dead-PID `.zidx.tmp.<pid>` artifacts older than 60s are swept immediately by `prune_cache`:
    let dead_tmp_path =
        env.cache.join("deadbeefdeadbeefdeadbeefdeadbeef.zidx.tmp.2147483646");
    fs::write(&dead_tmp_path, b"partial_tmp_payload").unwrap();
    #[cfg(unix)]
    {
        let stale = libc::timespec { tv_sec: 1_700_000_000, tv_nsec: 0 };
        let ts = [stale, stale];
        let cpath =
            std::ffi::CString::new(dead_tmp_path.to_str().unwrap()).unwrap();
        unsafe {
            libc::utimensat(libc::AT_FDCWD, cpath.as_ptr(), ts.as_ptr(), 0);
        }
        assert!(env.run_in(&repo, &["--zrg-warm", "."]).status.success());
        assert!(
            !dead_tmp_path.exists(),
            "dead-PID .zidx.tmp.<pid> older than 60s must be evicted by prune_cache"
        );
    }
}

#[cfg(unix)]
#[test]
fn disjoint_nested_git_live_delta_and_multiburst_pipe_telemetry() {
    let env = TestEnv::new("disjoint_nested_git_delta");
    let repo = env.path("repo");
    init_git_stub(&repo);
    let nested = repo.join("vendor/subrepo");
    fs::create_dir_all(&nested).unwrap();
    git(&nested, &["init", "-q"]);
    write_tree(
        &repo,
        &[
            ("vendor/subrepo/.gitignore", "*.subign\n"),
            ("vendor/subrepo/sub.rs", "pub const SUB_TOK: usize = 1;\n"),
            ("vendor/subrepo/skip.subign", "IGNORED_SUB_TOK\n"),
            ("active/exp_01.rs", "pub const ACTIVE_TOK_A: usize = 1;\n"),
        ],
    );
    assert!(
        env.run_in(&repo, &["--no-watch", "--zrg-warm", "."]).status.success()
    );

    // Mutate a directory completely disjoint from `vendor/subrepo/.git`:
    // both `--files` and content search must stay on the warm index via live delta
    // instead of poisoning the whole repo with `stale_zidx`.
    write_tree(
        &repo,
        &[("active/exp_02.rs", "pub const ACTIVE_TOK_B: usize = 2;\n")],
    );
    let tel = env.cache.with_extension("tel_nested");
    fs::create_dir_all(&tel).unwrap();
    let files_out = env
        .cmd_in(&repo)
        .env("ZRG_TELEMETRY", "1")
        .env("ZRG_TELEMETRY_DIR", &tel)
        .args(["--no-watch", "--files"])
        .output()
        .unwrap();
    assert!(files_out.status.success());
    let files_stdout = String::from_utf8_lossy(&files_out.stdout);
    assert!(
        files_stdout.contains("active/exp_02.rs")
            && !files_stdout.contains("skip.subign"),
        "unexpected --files output: {files_stdout}"
    );
    let files_events = fs::read_to_string(tel.join("events.tsv")).unwrap();
    assert!(
        files_events.contains("\tfiles_indexed\t"),
        "expected files_indexed on disjoint dirty dir with nested .git, got: {files_events}"
    );

    let hit_out = assert_indexed(&env, &repo, &["--no-watch", "ACTIVE_TOK_B"]);
    assert!(
        String::from_utf8_lossy(&hit_out.stdout).contains("active/exp_02.rs")
    );

    // Conversely, adding a brand-new `.git` inside `active` + a local `.gitignore` rule
    // must safely invalidate live delta and match `--no-index` byte-for-byte.
    fs::create_dir_all(repo.join("active/.git")).unwrap();
    write_tree(
        &repo,
        &[
            ("active/.gitignore", "exp_02.rs\n"),
            ("active/exp_03.rs", "pub const ACTIVE_TOK_B: usize = 3;\n"),
        ],
    );
    let got_nested_mut =
        env.run_in(&repo, &["--no-watch", "--sort", "path", "ACTIVE_TOK_B"]);
    let exp_nested_mut = env.run_in(
        &repo,
        &["--no-index", "--no-watch", "--sort", "path", "ACTIVE_TOK_B"],
    );
    assert_eq!(got_nested_mut.status.code(), exp_nested_mut.status.code());
    assert_eq!(got_nested_mut.stdout, exp_nested_mut.stdout);

    // Multi-burst upstream pipe stall (header written immediately, 300ms pause, then body)
    // must exclude the empty-pipe wait from `zrg`'s reported `wall_us`.
    let _ = fs::remove_file(tel.join("events.tsv"));
    let mut child = env
        .cmd_in(&repo)
        .env("ZRG_TELEMETRY", "1")
        .env("ZRG_TELEMETRY_DIR", &tel)
        .args(["MULTI_BURST_NEEDLE"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let mut sin = child.stdin.take().unwrap();
        sin.write_all(b"warmup header line\n").unwrap();
        sin.flush().unwrap();
        std::thread::sleep(Duration::from_millis(320));
        sin.write_all(b"second burst MULTI_BURST_NEEDLE hit\n").unwrap();
    }
    let pipe_out = child.wait_with_output().unwrap();
    assert!(pipe_out.status.success());
    let pipe_events = fs::read_to_string(tel.join("events.tsv")).unwrap();
    let cols: Vec<&str> =
        pipe_events.lines().next().unwrap().split('\t').collect();
    let wall_us: u64 = cols[3].parse().unwrap();
    assert!(
        wall_us < 150_000,
        "expected multi-burst empty-pipe stall (<150ms) excluded from wall_us, got {wall_us}us in {pipe_events}"
    );
}
