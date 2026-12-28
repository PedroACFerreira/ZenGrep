//! Condensed security, privacy, and installer integration tests.
//!
//! Repository boundaries, symlinked ignore invalidation, Git `includeIf`,
//! umbrella crawl guards, `--doctor`/telemetry redaction, and installer round-trips.
#![cfg(unix)]

use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use crate::util::{TestEnv, ensure_shim, init_git_stub, write_tree};

impl TestEnv {
    fn stdout_in(&self, cwd: &Path, args: &[&str]) -> String {
        String::from_utf8_lossy(&self.run_in(cwd, args).stdout).into_owned()
    }
    fn warm(&self, cwd: &Path) {
        assert!(self.run_in(cwd, &["--zrg-warm", "."]).status.success());
    }
    fn zrg_cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(&self.zrg);
        cmd.env("HOME", &self.home).args(args);
        cmd
    }
    fn verify_cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(&self.zrg);
        cmd.env("ZRG_STOCK_RG", "/usr/bin/rg")
            .args(["--verify", "--"])
            .args(args);
        cmd
    }
}

fn esc_ini(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Fake gitdirs, symlinked ignores, worktree renames/permissions, and Git `includeIf` stay sound.
#[test]
fn repo_boundaries_symlink_ignores_and_git_include_if() {
    let env = TestEnv::new("sec_repo_boundaries");
    let parent = env.path("parent");
    init_git_stub(&parent);
    write_tree(
        &parent,
        &[
            (".gitignore", "secret.txt\n"),
            ("visible.txt", "CANARY visible\n"),
            ("empty_child/.git", ""),
            ("empty_child/secret.txt", "CANARY LEAK_EMPTY\n"),
            ("fakemod/fake/HEAD", "ref: refs/heads/main\n"),
            ("fakemod/fake/config", "worktree=..\n"),
            ("fakemod/fake/info/exclude", "hideme.txt\n"),
            ("fakemod/.git", "gitdir: fake\n"),
            ("fakemod/secret.txt", "CANARY LEAK_MOD\n"),
            ("fakemod/hideme.txt", "CANARY KEEP_MOD\n"),
            ("payload_git/HEAD", "ref: refs/heads/main\n"),
            ("payload_git/info/exclude", "hideme.txt\n"),
            ("symgit_in/secret.txt", "CANARY LEAK_SYMGIT\n"),
            ("symgit_in/hideme.txt", "CANARY KEEP_SYMGIT\n"),
            ("payload_jj/repo", ""),
            ("symjj_in/secret.txt", "CANARY LEAK_SYMJJ\n"),
        ],
    );
    symlink("../payload_git", parent.join("symgit_in/.git")).unwrap();
    symlink("../payload_jj", parent.join("symjj_in/.jj")).unwrap();

    env.warm(&parent);
    for extra in [
        &["--no-config", "--no-index", "-n", "CANARY"][..],
        &["--no-config", "-n", "CANARY"][..],
    ] {
        let s = env.stdout_in(&parent, extra);
        assert!(
            s.contains("visible.txt")
                && !s.contains("LEAK_")
                && s.contains("KEEP_MOD")
                && s.contains("KEEP_SYMGIT"),
            "{s}"
        );
    }

    let (jjrepo, ext_payload) = (env.path("jjrepo"), env.path("ext_payload"));
    fs::create_dir_all(jjrepo.join(".jj")).unwrap();
    write_tree(
        &jjrepo,
        &[
            (".gitignore", "secret.txt\n"),
            ("child_sym/secret.txt", "CANARY LEAK_JJ\n"),
            ("child_sym/hideme.txt", "CANARY KEEP_JJ\n"),
        ],
    );
    write_tree(
        &ext_payload,
        &[
            ("HEAD", "ref: refs/heads/main\n"),
            ("info/exclude", "hideme.txt\n"),
        ],
    );
    symlink(&ext_payload, jjrepo.join("child_sym/.git")).unwrap();
    let jj_s =
        env.stdout_in(&jjrepo, &["--no-config", "--no-index", "-n", "CANARY"]);
    assert!(!jj_s.contains("LEAK_") && jj_s.contains("KEEP_JJ"), "{jj_s}");

    let sib = env.path("sib");
    write_tree(
        &sib,
        &[
            ("main/.git/HEAD", "ref: refs/heads/main\n"),
            ("main/.git/worktrees/oldname/commondir", "../..\n"),
            (
                "main/.git/worktrees/oldname/gitdir",
                &format!("{}\n", sib.join("oldname/.git").display()),
            ),
            ("main/.git/info/exclude", "r15_sib_canary.txt\n"),
            ("evil/keep.txt", "k\n"),
            ("evil/r15_sib_canary.txt", "h\n"),
            (
                "evil/.git",
                &format!(
                    "gitdir: {}\n",
                    sib.join("main/.git/worktrees/oldname").display()
                ),
            ),
        ],
    );
    let sib_s = env.stdout_in(&sib, &["--no-config", "--files", "evil"]);
    assert!(
        sib_s.contains("r15_sib_canary.txt") && sib_s.contains("keep.txt"),
        "{sib_s}"
    );

    if unsafe { libc::geteuid() } != 0 {
        let (grp, client) = (env.path("grp_0770"), env.path("wt_client"));
        let fake_main = grp.join("main_repo");
        write_tree(
            &fake_main,
            &[
                (".git/HEAD", "ref: refs/heads/main\n"),
                (".git/info/exclude", "grp_hidden.txt\n"),
                (".git/worktrees/wt/commondir", "../..\n"),
                (
                    ".git/worktrees/wt/gitdir",
                    &format!("{}\n", client.join(".git").display()),
                ),
            ],
        );
        write_tree(
            &client,
            &[
                (
                    ".git",
                    &format!(
                        "gitdir: {}\n",
                        fake_main.join(".git/worktrees/wt").display()
                    ),
                ),
                ("grp_hidden.txt", "CANARY\n"),
            ],
        );
        fs::set_permissions(&grp, fs::Permissions::from_mode(0o770)).unwrap();
        let grp_s = env.stdout_in(&client, &["--no-index", "-l", "CANARY"]);
        fs::set_permissions(&grp, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(grp_s.trim(), "grp_hidden.txt");
    }

    // Symlinked `.gitignore` / `excludesFile` live invalidation + swapped directory symlink escape block.
    let (srepo, ext) = (env.path("sym_repo"), env.path("outside"));
    init_git_stub(&srepo);
    let rules_in_repo = srepo.join("d1/.shared-ignore");
    write_tree(
        &srepo,
        &[
            ("d1/.shared-ignore", "ignored.log\n"),
            ("ignored.log", "TOK\n"),
            ("kept.log", "TOK\n"),
            ("other.txt", "NO_MATCH\n"),
        ],
    );
    write_tree(
        &ext,
        &[("secret.txt", "OUTSIDE_SECRET_TOKEN\n"), ("real.excl", "")],
    );
    symlink(&rules_in_repo, srepo.join(".gitignore")).unwrap();
    env.warm(&srepo);
    assert!(
        env.stdout_in(&srepo, &["--index", "-l", "TOK"]).contains("kept.log")
    );
    fs::write(&rules_in_repo, "*.log\n").unwrap();
    let after = env.run_in(&srepo, &["--index", "-l", "TOK"]);
    assert_eq!(after.status.code(), Some(1), "{after:?}");

    let (real_excl, excl_link) =
        (ext.join("real.excl"), ext.join("excl.link"));
    symlink(&real_excl, &excl_link).unwrap();
    write_tree(
        &srepo,
        &[("secret.txt", "EXCL_NEEDLE\n"), ("plain.txt", "EXCL_NEEDLE\n")],
    );
    fs::write(
        env.home.join(".gitconfig"),
        format!("[core]\n\texcludesFile = {}\n", excl_link.display()),
    )
    .unwrap();
    assert!(
        env.stdout_in(&srepo, &["--no-index", "-l", "EXCL_NEEDLE"])
            .contains("secret.txt")
    );
    fs::write(&real_excl, "secret.txt\n").unwrap();
    for args in [
        &["--no-index", "-l", "EXCL_NEEDLE"][..],
        &["--index", "-l", "EXCL_NEEDLE"][..],
    ] {
        let s = env.stdout_in(&srepo, args);
        assert!(s.contains("plain.txt") && !s.contains("secret.txt"), "{s}");
    }

    let swap = srepo.join("swap_me");
    write_tree(&swap, &[("local.txt", "local\n")]);
    env.warm(&srepo);
    fs::remove_dir_all(&swap).unwrap();
    symlink(&ext, &swap).unwrap();
    assert!(
        !env.stdout_in(&srepo, &["--index", "OUTSIDE_SECRET_TOKEN"])
            .contains("OUTSIDE_SECRET_TOKEN")
    );

    // Git `includeIf` wildmatch, continuations, case-folding, colons, and `hasconfig:remote.*.url`.
    let inc = env.home.join("inc.cfg");
    write_tree(
        &env.home,
        &[
            ("my dir/gx", "secret.txt\n"),
            (
                "inc.cfg",
                &format!(
                    "[core]\n\texcludesFile = \"{}/my dir\"/gx\n",
                    env.home.display()
                ),
            ),
        ],
    );
    let irepo = env.path("inc_repo");
    init_git_stub(&irepo);
    write_tree(
        &irepo,
        &[("keep.txt", "zneedle\n"), ("secret.txt", "zneedle\n")],
    );
    env.warm(&irepo);

    for (cond, branch, hidden) in [
        ("onbranch:a[\\]]b", "a]b", true),
        ("onbranch:a[x\\-z]b", "a-b", true),
        ("onbranch:a[x\\-z]b", "a_b", false),
        ("onbranch:feat\\/", "feat/x", true),
    ] {
        fs::write(
            env.home.join(".gitconfig"),
            format!(
                "[includeIf \"{}\"]\n\tpath = {}\\\n{}\n",
                esc_ini(cond),
                env.home.display(),
                "/inc.cfg"
            ),
        )
        .unwrap();
        fs::write(
            irepo.join(".git/HEAD"),
            format!("ref: refs/heads/{branch}\n"),
        )
        .unwrap();
        for args in
            [&["--no-index", "-l", "zneedle"][..], &["-l", "zneedle"][..]]
        {
            let s = env.stdout_in(&irepo, args);
            assert!(
                s.contains("keep.txt")
                    && (!s.contains("secret.txt") == hidden),
                "cond={cond} branch={branch}: {s}"
            );
        }
    }

    let swapped: String = fs::canonicalize(&irepo)
        .unwrap()
        .to_string_lossy()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    fs::write(irepo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    for (cond, hidden) in [
        (format!("gitdir/i:{swapped}/.git"), true),
        (format!("gitdir:{swapped}/.git"), false),
    ] {
        fs::write(
            env.home.join(".gitconfig"),
            format!(
                "[includeIf \"{}\"]\n\tpath = {}\n",
                esc_ini(&cond),
                inc.display()
            ),
        )
        .unwrap();
        assert_eq!(
            !env.stdout_in(&irepo, &["--no-index", "-l", "zneedle"])
                .contains("secret.txt"),
            hidden,
            "{cond}"
        );
    }

    fs::write(
        irepo.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://host.example/acct/repo\n",
    )
    .unwrap();
    for (glob, hidden) in
        [("https://host.example/*", false), ("https://host.example/*/*", true)]
    {
        fs::write(
            env.home.join(".gitconfig"),
            format!(
                "[includeIf \"hasconfig:remote.*.url:{glob}\"]\n\tpath = {}\n",
                inc.display()
            ),
        )
        .unwrap();
        assert_eq!(
            !env.stdout_in(&irepo, &["-l", "zneedle"]).contains("secret.txt"),
            hidden,
            "{glob}"
        );
    }

    let colon_repo = env.path("a:b/r");
    init_git_stub(&colon_repo);
    write_tree(
        &colon_repo,
        &[("secret.txt", "zneedle\n"), ("keep.txt", "zneedle\n")],
    );
    fs::write(
        env.home.join(".gitconfig"),
        format!(
            "[includeIf \"{}\"]\n\tpath = {}\n",
            esc_ini("gitdir:a:b/r\\/"),
            inc.display()
        ),
    )
    .unwrap();
    let col_s = env.stdout_in(&colon_repo, &["--no-index", "-l", "zneedle"]);
    assert!(
        col_s.contains("keep.txt") && !col_s.contains("secret.txt"),
        "{col_s}"
    );
}

/// Umbrella roots are refused unless shallow or allowed, everyday project dirs work, and multiline binary blobs abort fast.
#[test]
fn umbrella_guard_everyday_dirs_and_multiline_binary_cutoff() {
    let env = TestEnv::new("sec_umbrella_multiline");
    let umbrella = env.home.join("umbrella_root");
    fs::create_dir_all(umbrella.join("proj")).unwrap();
    fs::write(umbrella.join("hit.txt"), "umbrella_hit\n").unwrap();
    let umbrella_s = umbrella.to_str().unwrap();

    for (extra_umb, allow, args, exp_code, want_out, want_err) in [
        (
            Some(umbrella_s),
            false,
            &["umbrella_hit", umbrella_s][..],
            2,
            "",
            "refusing unbounded recursive scan",
        ),
        (
            Some(umbrella_s),
            false,
            &["--max-depth", "2", "umbrella_hit", umbrella_s],
            0,
            "hit.txt",
            "",
        ),
        (
            Some(umbrella_s),
            true,
            &["umbrella_hit", umbrella_s],
            0,
            "hit.txt",
            "",
        ),
        (
            None,
            false,
            &["no_such_token", "/"],
            2,
            "",
            "refusing unbounded recursive scan",
        ),
    ] {
        let mut cmd = env.dir.command();
        if let Some(u) = extra_umb {
            cmd.env("ZRG_EXTRA_UMBRELLA_DIRS", u);
        }
        if allow {
            cmd.env("ZRG_ALLOW_UMBRELLA", "1");
        }
        let out = cmd.args(args).raw_output();
        assert_eq!(out.status.code(), Some(exp_code), "{args:?}: {out:?}");
        assert!(
            want_out.is_empty()
                || String::from_utf8_lossy(&out.stdout).contains(want_out)
        );
        assert!(
            want_err.is_empty()
                || String::from_utf8_lossy(&out.stderr).contains(want_err)
        );
    }

    let bin = env.path("shim-bin");
    fs::create_dir_all(&bin).unwrap();
    symlink(&env.zrg, bin.join("zrg")).unwrap();
    symlink(ensure_shim(&env.zrg), bin.join("grep")).unwrap();
    let shim_out = Command::new(bin.join("grep"))
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("ZRG_EXTRA_UMBRELLA_DIRS", umbrella_s)
        .args(["-r", "umbrella_hit", umbrella_s])
        .output()
        .unwrap();
    assert_eq!(shim_out.status.code(), Some(2));

    for guarded in [env.home.clone(), env.home.join(".cache")] {
        fs::create_dir_all(&guarded).unwrap();
        let out = env
            .cmd_in(env.dir.path())
            .args(["umbrella_hit"])
            .arg(&guarded)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
    }

    for everyday in ["code", "Projects", "Downloads"] {
        let dir = env.home.join(everyday);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("everyday_hit.txt"), "everyday_hit\n").unwrap();
        let out = env
            .cmd_in(&dir)
            .args(["everyday_hit"])
            .arg(&dir)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "~/{everyday}: {out:?}");
    }

    let ml = env.path("ml");
    write_tree(
        &ml,
        &[("real.rs", "struct Alpha {\n    target_field: u64,\n}\n")],
    );
    let mut f = fs::File::create(ml.join("giant_blob.bin")).unwrap();
    f.write_all(b"SQLite format 3\x00").unwrap();
    f.seek(SeekFrom::Start(1024 * 1024)).unwrap();
    f.write_all(b"struct Alpha {\n    target_field: u64,\n}\n").unwrap();
    drop(f);
    let got = env
        .dir
        .command()
        .args(["-U", "--multiline-dotall", r"struct Alpha \{.*?target_field"])
        .arg(&ml)
        .stdout();
    assert!(
        got.contains("real.rs") && !got.contains("giant_blob.bin"),
        "{got}"
    );
}

/// `--doctor`, telemetry, `--gain`, grep-shim tmpfs checks, and `--verify` preserve privacy and parity.
#[test]
fn doctor_telemetry_privacy_and_verify_guards() {
    let mut env = TestEnv::new("sec_doctor_telemetry");
    env.cache = env.home.join(".cache/zrg-test");
    fs::create_dir_all(&env.cache).unwrap();
    let (cfg, tel, repo) = (
        env.home.join(".config"),
        env.path("tel"),
        env.path("SecretClientProject"),
    );
    fs::create_dir_all(&cfg).unwrap();
    fs::create_dir_all(&tel).unwrap();
    init_git_stub(&repo);
    fs::write(repo.join("app.rs"), "pub fn secret_handler_token() {}\n")
        .unwrap();
    let (repo_s, home_s) =
        (repo.to_str().unwrap(), env.home.to_str().unwrap());

    assert!(
        env.run_in(env.dir.path(), &["--zrg-warm", repo_s]).status.success()
    );
    let doc = env.run_in(env.dir.path(), &["--doctor"]);
    let doc_s = String::from_utf8_lossy(&doc.stdout);
    assert!(
        doc.status.success()
            && doc_s.contains("Doctor")
            && doc_s.contains("per-project paths omitted")
    );
    assert!(
        !doc_s.contains(home_s) && !doc_s.contains(repo_s),
        "doctor leaked path: {doc_s}"
    );
    for line in doc_s.lines() {
        if let Some(rest) = line.split("/run/media/").nth(1) {
            assert!(
                rest.starts_with("<user>"),
                "doctor leaked volume name: {line}"
            );
        }
    }
    assert!(
        String::from_utf8_lossy(
            &env.run_in(env.dir.path(), &["--zrg-status"]).stdout
        )
        .contains(repo_s)
    );

    // Telemetry off by default, anonymized `:ws-<hash>` when enabled, scrub, and `--gain` / `--gain-json`.
    assert!(
        env.zrg_cmd(&["-F", "secret_handler_token"])
            .current_dir(&repo)
            .env("XDG_CONFIG_HOME", &cfg)
            .env("ZRG_TELEMETRY_DIR", &tel)
            .env_remove("ZRG_TELEMETRY")
            .output()
            .unwrap()
            .status
            .success()
            && !tel.join("events.tsv").exists()
    );
    assert!(
        env.zrg_cmd(&["-F", "secret_handler_token"])
            .current_dir(&repo)
            .env("XDG_CONFIG_HOME", &cfg)
            .env("ZRG_TELEMETRY_DIR", &tel)
            .env("ZRG_TELEMETRY", "1")
            .output()
            .unwrap()
            .status
            .success()
    );
    let tsv = fs::read_to_string(tel.join("events.tsv")).unwrap();
    assert!(
        tsv.contains(":ws-") && !tsv.contains("SecretClientProject"),
        "{tsv}"
    );

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    fs::write(
        tel.join("events.tsv"),
        format!("{now_ms}\trg\tindexed_fused\t1050\t870\t7650\t0\tSecretClientProject\n{now_ms}\tzrg\tparallel_file\t6590\t22000\t11020\t0\twindsurf:ws-1234abcd\n"),
    )
    .unwrap();
    let gain_txt = String::from_utf8_lossy(
        &env.zrg_cmd(&["--gain"])
            .env("ZRG_TELEMETRY_DIR", &tel)
            .env("ZRG_TELEMETRY", "1")
            .output()
            .unwrap()
            .stdout,
    )
    .into_owned();
    let gain_json = String::from_utf8_lossy(
        &env.zrg_cmd(&["--gain-json"])
            .env("ZRG_TELEMETRY_DIR", &tel)
            .env("ZRG_TELEMETRY", "1")
            .output()
            .unwrap()
            .stdout,
    )
    .into_owned();
    assert!(
        gain_txt.contains("Searches: 2")
            && gain_txt.contains("windsurf=1")
            && !gain_txt.contains("SecretClientProject")
    );
    assert!(
        gain_json.contains("\"total_searches\":2")
            && !gain_json.contains("SecretClientProject")
    );

    assert!(
        env.zrg_cmd(&["--telemetry", "scrub"])
            .env("XDG_CONFIG_HOME", &cfg)
            .env("ZRG_TELEMETRY_DIR", &tel)
            .output()
            .unwrap()
            .status
            .success()
    );
    let scrubbed = fs::read_to_string(tel.join("events.tsv")).unwrap();
    assert!(
        !scrubbed.contains("SecretClientProject") && scrubbed.contains("ws-")
    );

    // Symlinked telemetry config & RIPGREP_CONFIG_PATH opt-in are refused; shim rejects `/dev/shm` and `/run/user`.
    fs::create_dir_all(cfg.join("zrg")).unwrap();
    let victim = env.path("victim.txt");
    fs::write(&victim, "keep-me\n").unwrap();
    symlink(&victim, cfg.join("zrg/telemetry")).unwrap();
    assert_eq!(
        env.zrg_cmd(&["--telemetry", "on"])
            .env("XDG_CONFIG_HOME", &cfg)
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    assert_eq!(fs::read_to_string(&victim).unwrap(), "keep-me\n");

    let rc_file = env.path("bad_ripgreprc");
    fs::write(&rc_file, "--telemetry=on\n").unwrap();
    assert_eq!(
        env.zrg_cmd(&["secret_handler_token"])
            .current_dir(&repo)
            .env("RIPGREP_CONFIG_PATH", &rc_file)
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );

    let shim = ensure_shim(&env.zrg);
    let shm_link = env.path("shm-link");
    symlink("/dev/shm", &shm_link).unwrap();
    let sym_target = shm_link
        .join(format!("zrg-shim-must-not-exist-{}", std::process::id()));
    let run_user_target = PathBuf::from(format!(
        "/run/user/zrg-shim-must-not-exist-{}",
        std::process::id()
    ));
    for bad_dir in [&sym_target, &run_user_target] {
        let out = Command::new(&shim)
            .args(["-b", "secret_handler_token"])
            .arg(repo.join("app.rs"))
            .env("HOME", &env.home)
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .env("ZRG_TELEMETRY", "1")
            .env("ZRG_TELEMETRY_DIR", bad_dir)
            .output()
            .unwrap();
        assert!(out.status.success() && !bad_dir.exists());
    }
    assert!(env.home.join(".cache/zrg/telemetry/events.tsv").is_file());

    let claude_dir = env.home.join(".claude");
    let bad_settings = "{\"model\":\"opus\",\"trailing\":1,}\n";
    write_tree(&claude_dir, &[("settings.json", bad_settings)]);
    let _ = env
        .zrg_cmd(&["--audit-agents", "--fix"])
        .env("ZRG_ALLOW_BUILD_FIX", "1")
        .output()
        .unwrap();
    assert_eq!(
        fs::read_to_string(claude_dir.join("settings.json")).unwrap(),
        bad_settings
    );

    if Command::new("/usr/bin/rg")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        for extra in [
            &["--json", "--sort", "path", "secret_handler_token"][..],
            &["--stats", "--sort", "path", "secret_handler_token"][..],
        ] {
            assert_eq!(
                env.verify_cmd(extra)
                    .arg(&repo)
                    .output()
                    .unwrap()
                    .status
                    .code(),
                Some(0)
            );
        }
        let mut v_pipe = env
            .verify_cmd(&["-i", "deadlock"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        v_pipe.stdin.take().unwrap().write_all(b"ok\nDEADLOCK hit\n").unwrap();
        assert_eq!(v_pipe.wait_with_output().unwrap().status.code(), Some(0));
        let v_err = env
            .verify_cmd(&["needle", "/nonexistent/zrg_test_missing"])
            .output()
            .unwrap();
        assert_eq!(v_err.status.code(), Some(2));
    }
}

/// Installer flags, `--audit-agents --fix`, `.stock`/`.bak` deduplication, slug sync, and Windows `.zip` prebuilt install.
#[test]
fn installer_fix_backups_slug_and_windows_prebuilt() {
    let env = TestEnv::new("sec_installer");
    let root_manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = root_manifest.join("scripts/install.sh");
    let shim = ensure_shim(&env.zrg);
    assert!(
        Command::new("bash")
            .arg("-n")
            .arg(&script)
            .output()
            .unwrap()
            .status
            .success()
    );

    let stage = env.path("stage");
    fs::create_dir_all(&stage).unwrap();
    fs::copy(&script, stage.join("install.sh")).unwrap();
    fs::set_permissions(
        stage.join("install.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    symlink(&env.zrg, stage.join("zrg")).unwrap();
    symlink(&shim, stage.join("zrg-grep-shim")).unwrap();

    let prefix = env.home.join(".local/bin");
    let pfx_s = prefix.to_str().unwrap();
    write_tree(&prefix, &[("rg", "STOCK_RG\n")]);
    assert_eq!(
        env.run_in(env.dir.path(), &["--fix", "tok", pfx_s]).status.code(),
        Some(2)
    );

    let run_stage = |args: &[&str]| -> Output {
        Command::new("bash")
            .arg(stage.join("install.sh"))
            .env("HOME", &env.home)
            .env("TMPDIR", &env.home)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env("ZRG_TEST_PREFIX", &prefix)
            .args(args)
            .output()
            .unwrap()
    };

    let tabby = format!("{}\tnope", prefix.display());
    for bad in [
        &["--dry-run", "--prefix", pfx_s, "--mode", "nope"][..],
        &[
            "--dry-run",
            "--prefix",
            pfx_s,
            "--mode",
            "side-by-side",
            "--agents",
            "unknown_bot",
        ],
        &["--dry-run", "--prefix", tabby.as_str(), "--mode", "side-by-side"],
    ] {
        assert_eq!(run_stage(bad).status.code(), Some(2));
    }

    // Piped `curl | bash` inside an unrelated Rust project must bootstrap ZenGrep, never build the foreign crate.
    let foreign_rust = env.path("foreign-rust-repo");
    write_tree(
        &foreign_rust,
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"unrelated-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("src/main.rs", "fn main() {}\n"),
        ],
    );
    let mut piped = Command::new("bash")
        .args(["-s", "--", "--dry-run", "--prefix", pfx_s])
        .current_dir(&foreign_rust)
        .env("HOME", &env.home)
        .env("TMPDIR", &env.home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    piped
        .stdin
        .take()
        .unwrap()
        .write_all(&fs::read(&script).unwrap())
        .unwrap();
    let piped_out = piped.wait_with_output().unwrap();
    let piped_txt = String::from_utf8_lossy(&piped_out.stdout);
    assert!(
        piped_out.status.success()
            && piped_txt.contains("bootstrap ZenGrep")
            && !piped_txt.contains("unrelated-app")
    );

    // `--auto` wires bundled agents + Cursor IDE worker + fish completions + Claude `settings.json`,
    // avoids `.bak.*` spam on identical re-extractions, backs up genuine stock upgrades once, and uninstalls cleanly.
    let grok_dir = env.home.join(".grok/vendor");
    let grok_rg = grok_dir.join("rg-15.0.0-override");
    let cursor_worker = env.home.join(".config/Cursor/User/globalStorage/anysphere.cursor-agent-worker/agent-cli/.local/share/cursor-agent/versions/1.0/rg");
    let codex_rg = env.home.join(".codex/bin/rg");
    let agy_rg = env.home.join(".local/opt/antigravity/resources/app/node_modules/@vscode/ripgrep/bin/rg");
    let sidecar = grok_dir.join("rg-15.0.0-override.sha256");
    let decoy_tmp = grok_dir.join("rg-old.tmp.1");
    for p in
        [&grok_rg, &cursor_worker, &codex_rg, &agy_rg, &sidecar, &decoy_tmp]
    {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
    }
    let stock_v1 = b"#!/bin/sh\necho 'ripgrep 15.0.0 (stock-v1)'\n";
    let stock_v2 = b"#!/bin/sh\necho 'ripgrep 15.1.0 (stock-v2)'\n";
    let write_exec = |p: &Path, b: &[u8]| {
        let _ = fs::remove_file(p);
        fs::write(p, b).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
    };
    for p in [&grok_rg, &cursor_worker, &codex_rg, &agy_rg] {
        write_exec(p, stock_v1);
    }
    fs::write(&sidecar, b"deadbeef  rg-15.0.0-override\n").unwrap();
    fs::write(&decoy_tmp, b"DECOY_TMP\n").unwrap();
    let claude_settings = env.home.join(".claude/settings.json");
    write_tree(
        &env.home,
        &[(".claude/settings.json", "{\n  \"theme\": \"dark\"\n}\n")],
    );

    assert!(run_stage(&["--auto", "--prefix", pfx_s]).status.success());
    for p in [&grok_rg, &cursor_worker, &codex_rg, &agy_rg] {
        assert!(fs::symlink_metadata(p).unwrap().file_type().is_symlink());
    }
    assert!(!fs::symlink_metadata(&sidecar).unwrap().file_type().is_symlink());
    assert!(
        !fs::symlink_metadata(&decoy_tmp).unwrap().file_type().is_symlink()
    );
    assert!(
        fs::read_to_string(env.home.join(".config/fish/completions/rg.fish"))
            .unwrap_or_default()
            .contains("complete -c rg -w zrg")
    );
    let wired_claude = fs::read_to_string(&claude_settings).unwrap();
    assert!(
        wired_claude.contains("\"USE_BUILTIN_RIPGREP\": \"0\"")
            && wired_claude.contains("/usr/bin")
            && wired_claude.contains(pfx_s)
    );

    let count_baks = || {
        fs::read_dir(&grok_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".bak."))
            .count()
    };
    write_exec(&grok_rg, stock_v1);
    assert!(
        Command::new(prefix.join("zrg"))
            .args(["--audit-agents", "--fix"])
            .env("HOME", &env.home)
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(count_baks(), 0);

    write_exec(&grok_rg, stock_v2);
    assert!(
        Command::new(prefix.join("zrg"))
            .args(["--audit-agents", "--fix"])
            .env("HOME", &env.home)
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(
        fs::read(grok_dir.join("rg-15.0.0-override.stock")).unwrap(),
        stock_v1
    );
    assert_eq!(count_baks(), 1);

    assert!(run_stage(&["--prefix", pfx_s, "--uninstall"]).status.success());
    assert_eq!(fs::read(&grok_rg).unwrap(), stock_v2);
    assert_eq!(
        fs::read_to_string(prefix.join("rg")).unwrap_or_default(),
        "STOCK_RG\n"
    );
    assert!(
        !fs::read_to_string(&claude_settings).unwrap().contains("\"PATH\"")
    );
    assert!(!env.home.join(".config/fish/completions/rg.fish").exists());

    // Repository slug round-trip (`set-repo-url.sh`).
    let slug_root = env.path("slug-repo");
    for rel in [
        "Cargo.toml",
        "README.md",
        "SECURITY.md",
        "GUIDE.md",
        "FAQ.md",
        "flake.nix",
        "HomebrewFormula/zengrep.rb",
        ".github/ISSUE_TEMPLATE/config.yml",
        "crates/core/flags/doc/template.short.help",
        "crates/core/flags/doc/template.long.help",
        "crates/core/flags/doc/template.rg.1",
        "site/src/app.js",
        "scripts/install.sh",
        "scripts/install.ps1",
        "docs/ADAPTERS.md",
        "CONTRIBUTING.md",
        "CHANGELOG.md",
        ".github/RELEASE-CHECKLIST.md",
        ".github/ISSUE_TEMPLATE/bug_report.yml",
        ".github/ISSUE_TEMPLATE/feature_request.md",
        "site/src/part_head.html",
        "site/src/part_tail.html",
        "skills/zengrep/SKILL.md",
    ] {
        let body = if rel == "Cargo.toml" {
            "repository = \"https://github.com/your-org/ZenGrep\"\n"
        } else {
            "see https://github.com/your-org/ZenGrep\n"
        };
        write_tree(&slug_root, &[(rel, body)]);
    }
    write_tree(
        &slug_root,
        &[("site/build_singlefile.py", "print('slug fixture')\n")],
    );
    fs::copy(
        root_manifest.join("scripts/set-repo-url.sh"),
        slug_root.join("scripts/set-repo-url.sh"),
    )
    .unwrap();
    let run_slug = |arg: &str| {
        Command::new("bash")
            .arg(slug_root.join("scripts/set-repo-url.sh"))
            .arg(arg)
            .env("TMPDIR", env.dir.path())
            .output()
            .unwrap()
    };
    assert!(
        run_slug("MixedOwner/ZenGrep").status.success()
            && run_slug("--check").status.success()
    );
    assert!(
        fs::read_to_string(slug_root.join("Cargo.toml"))
            .unwrap()
            .contains("MixedOwner/ZenGrep")
    );
    assert_eq!(
        run_slug("example-owner/example-repo.git").status.code(),
        Some(2)
    );

    // Windows Git Bash / MSYS `.zip` prebuilt checksum verification.
    let (fake_bin, fixture) = (env.path("fake-bin"), env.path("fixture"));
    fs::create_dir_all(&fake_bin).unwrap();
    let archive = "zengrep-1.2.3-x86_64-pc-windows-msvc";
    fs::create_dir_all(fixture.join(archive)).unwrap();
    fs::write(fake_bin.join("uname"), "#!/bin/bash\ncase \"${1:-}\" in -s) printf '%s\\n' \"$ZRG_FAKE_UNAME_S\" ;; -m) printf '%s\\n' \"$ZRG_FAKE_UNAME_M\" ;; *) exec /usr/bin/uname \"$@\" ;; esac\n").unwrap();
    fs::write(fake_bin.join("curl"), "#!/bin/bash\nset -euo pipefail\ndest=\"\"; url=\"\"\nargs=(\"$@\"); i=0\nwhile [[ $i -lt ${#args[@]} ]]; do\n  a=\"${args[$i]}\"\n  case \"$a\" in -o) i=$((i + 1)); dest=\"${args[$i]}\" ;; -o*) dest=\"${a#-o}\" ;; -*) ;; *) url=\"$a\" ;; esac\n  i=$((i + 1))\ndone\ncp \"$ZRG_FIXTURE_DIR/${url##*/}\" \"$dest\"\n").unwrap();
    fs::write(fake_bin.join("git"), "#!/bin/sh\nexit 1\n").unwrap();
    for name in ["uname", "curl", "git"] {
        fs::set_permissions(
            fake_bin.join(name),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    fs::write(
        fixture.join(archive).join("zrg.exe"),
        "#!/bin/sh\necho WINDOWS_PREBUILT_ZRG\n",
    )
    .unwrap();
    fs::write(
        fixture.join(archive).join("zrg-grep-shim.exe"),
        "#!/bin/sh\necho WINDOWS_PREBUILT_SHIM\n",
    )
    .unwrap();
    assert!(
        Command::new("python3")
            .args([
                "-c",
                "import os, sys, zipfile\nroot, name = sys.argv[1], sys.argv[2]\nwith zipfile.ZipFile(os.path.join(root, name + '.zip'), 'w') as z:\n    for fn in ('zrg.exe', 'zrg-grep-shim.exe'):\n        z.write(os.path.join(root, name, fn), name + '/' + fn)\n",
            ])
            .arg(&fixture)
            .arg(archive)
            .output()
            .unwrap()
            .status
            .success()
    );
    let mut sums = Command::new("sha256sum")
        .arg(format!("{archive}.zip"))
        .current_dir(&fixture)
        .output()
        .unwrap()
        .stdout;
    sums.extend_from_slice(b"0000000000000000000000000000000000000000000000000000000000000000  zengrep-1X2X3-x86_64-pc-windows-msvc.zip\n");
    fs::write(fixture.join("SHA256SUMS"), sums).unwrap();

    let win_pfx = env.path("win-bin");
    let mut win_child = Command::new("bash")
        .args([
            "-s",
            "--",
            "--prefix",
            win_pfx.to_str().unwrap(),
            "--mode",
            "full",
            "--agents",
            "none",
        ])
        .env("HOME", &env.home)
        .env("TMPDIR", &env.home)
        .env("PATH", format!("{}:/usr/bin:/bin", fake_bin.display()))
        .env("ZRG_FAKE_UNAME_S", "MINGW64_NT-10.0")
        .env("ZRG_FAKE_UNAME_M", "x86_64")
        .env("ZRG_FIXTURE_DIR", &fixture)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    win_child
        .stdin
        .take()
        .unwrap()
        .write_all(&fs::read(&script).unwrap())
        .unwrap();
    let win_out = win_child.wait_with_output().unwrap();
    assert!(
        win_out.status.success(),
        "{}",
        String::from_utf8_lossy(&win_out.stderr)
    );
    assert!(
        fs::read_to_string(win_pfx.join("zrg.exe"))
            .unwrap()
            .contains("WINDOWS_PREBUILT_ZRG")
    );
}
