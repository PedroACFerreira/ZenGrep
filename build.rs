fn main() {
    set_git_revision_hash();
    set_engine_fingerprint();
    set_windows_exe_options();
}

/// Embed a Windows manifest and set some linker options.
///
/// The main reason for this is to enable long path support on Windows. This
/// still, I believe, requires enabling long path support in the registry. But
/// if that's enabled, then this will let ripgrep use C:\... style paths that
/// are longer than 260 characters.
fn set_windows_exe_options() {
    static MANIFEST: &str = "pkg/windows/Manifest.xml";

    let Ok(target_os) = std::env::var("CARGO_CFG_TARGET_OS") else { return };
    let Ok(target_env) = std::env::var("CARGO_CFG_TARGET_ENV") else { return };
    if !(target_os == "windows" && target_env == "msvc") {
        return;
    }
    if !cfg!(windows)
        && std::env::var_os("PATH").is_none_or(|p| {
            !std::env::split_paths(&p).any(|d| d.join("mt.exe").is_file())
        })
    {
        return;
    }

    let Ok(mut manifest) = std::env::current_dir() else { return };
    manifest.push(MANIFEST);
    let Some(manifest) = manifest.to_str() else { return };

    println!("cargo:rerun-if-changed={MANIFEST}");
    // Embed the Windows application manifest file.
    println!("cargo:rustc-link-arg-bin=zrg=/MANIFEST:EMBED");
    println!("cargo:rustc-link-arg-bin=zrg=/MANIFESTINPUT:{manifest}");
}

/// Embed `ZRG_ENGINE_FP`, 8 hex digits identifying the engine's source code.
///
/// Background watchers outlive upgrades, so clients only talk to a watcher with
/// the same fingerprint. The git hash is not enough: a build from an uncommitted
/// tree carries the hash of the commit before it.
fn set_engine_fingerprint() {
    fn collect(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for ent in rd.flatten() {
            let Ok(ft) = ent.file_type() else { continue };
            let path = ent.path();
            if ft.is_dir() {
                collect(&path, out);
            } else if ft.is_file()
                && path.extension().is_some_and(|ext| ext == "rs")
            {
                out.push(path);
            }
        }
    }

    let mut files = vec!["Cargo.toml".into(), "Cargo.lock".into()];
    collect("crates".as_ref(), &mut files);
    files.sort();
    // FNV-1a over every path and its contents.
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for path in &files {
        let body = std::fs::read(path).unwrap_or_default();
        for &b in path.to_string_lossy().as_bytes().iter().chain(&body) {
            h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
    }
    let fp = (h >> 32) as u32 ^ h as u32;
    println!("cargo:rustc-env=ZRG_ENGINE_FP={fp:08x}");

    for path in ["build.rs", "Cargo.toml", "Cargo.lock", "crates"] {
        if std::path::Path::new(path).exists() {
            println!("cargo:rerun-if-changed={path}");
        }
    }
    // Track `.git/logs/HEAD` for both normal repos and linked worktrees (`.git` file with `gitdir:`).
    let git_meta = std::path::Path::new(".git");
    let git_dir = if git_meta.is_file() {
        std::fs::read_to_string(git_meta).ok().and_then(|s| {
            s.trim()
                .strip_prefix("gitdir:")
                .map(|p| std::path::PathBuf::from(p.trim()))
        })
    } else {
        Some(git_meta.to_path_buf())
    };
    if let Some(gd) = git_dir {
        let head_log = gd.join("logs/HEAD");
        if head_log.exists() {
            println!("cargo:rerun-if-changed={}", head_log.display());
        }
    }
}

/// Make the current git hash available to the build as the environment
/// variable `RIPGREP_BUILD_GIT_HASH`.
fn set_git_revision_hash() {
    use std::process::Command;

    let args = &["rev-parse", "--short=10", "HEAD"];
    let output = Command::new("git").args(args).output();
    match output {
        Ok(output) => {
            let rev =
                String::from_utf8_lossy(&output.stdout).trim().to_string();
            if rev.is_empty() {
                println!(
                    "cargo:warning=output from `git rev-parse` is empty, \
                     so skipping embedding of commit hash"
                );
                return;
            }
            println!("cargo:rustc-env=RIPGREP_BUILD_GIT_HASH={rev}");
        }
        Err(e) => {
            println!(
                "cargo:warning=failed to run `git rev-parse`, \
                 so skipping embedding of commit hash: {e}"
            );
        }
    }
}
