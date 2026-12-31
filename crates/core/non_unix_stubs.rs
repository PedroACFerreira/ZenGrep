/*!
Fallback stubs for targets without `trigram_index` or `parallel_file` (`WASI`).
*/

pub(crate) mod parallel_file {
    use std::io;
    use termcolor::WriteColor;

    use crate::{
        flags::{HiArgs, SearchMode},
        haystack::Haystack,
        search::{SearchResult, SearchWorker},
    };

    #[inline]
    pub(crate) fn search_haystack<W: WriteColor>(
        _args: &HiArgs,
        _mode: SearchMode,
        haystack: &Haystack,
        worker: &mut SearchWorker<W>,
        sampled_bytes: Option<&mut u64>,
    ) -> io::Result<SearchResult> {
        if let Some(acc) = sampled_bytes
            && let Some(len) = haystack
                .known_len()
                .or_else(|| haystack.path().metadata().ok().map(|m| m.len()))
        {
            *acc = acc.saturating_add(len);
        }
        worker.search(haystack)
    }
}

pub(crate) mod trigram_index {
    use std::path::{Path, PathBuf};

    use crate::flags::{HiArgs, SearchMode};

    pub(crate) const AUTO_INDEX_MIN_FILES: usize = usize::MAX;
    pub(crate) const AUTO_INDEX_MIN_BYTES: u64 = u64::MAX;
    pub(crate) const AUTO_INDEX_MIN_MILLIS: u128 = u128::MAX;
    pub(crate) const AUTO_INDEX_SLOW_WALK_MILLIS: u128 = u128::MAX;

    #[inline]
    pub(crate) fn build_index_for_root(
        _canon_root: &Path,
        _threads: usize,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    #[inline]
    pub(crate) fn spawn_auto_index_for_roots(_roots: &[(PathBuf, PathBuf)]) {}

    #[inline]
    pub(crate) fn spawn_auto_index_for_real_git_roots(
        _roots: &[(PathBuf, PathBuf)],
    ) {
    }

    #[inline]
    pub(crate) fn try_search_indexed(
        _args: &HiArgs,
        _mode: SearchMode,
    ) -> anyhow::Result<Option<bool>> {
        Ok(None)
    }

    #[inline]
    pub(crate) fn try_files_indexed(
        _args: &HiArgs,
    ) -> anyhow::Result<Option<bool>> {
        Ok(None)
    }

    pub(crate) fn status_report(
        _target_root: Option<&Path>,
    ) -> anyhow::Result<String> {
        Ok("ZenGrep (.zidx) trigram catalog: Unix/Windows-only (standard SIMD walker active on this target)\n"
            .to_owned())
    }

    pub(crate) fn doctor_status_report(
        target_root: Option<&Path>,
    ) -> anyhow::Result<String> {
        status_report(target_root)
    }

    pub(crate) fn warm_roots_report(
        _roots: &[PathBuf],
        _threads: usize,
    ) -> anyhow::Result<String> {
        Ok("ZenGrep (.zidx) trigram catalog is Unix/Windows-only; no index needed on this target.\n".to_owned())
    }

    pub(crate) fn clear_cache() -> anyhow::Result<String> {
        Ok("ZenGrep cache is empty (Unix/Windows-only catalog).\n".to_owned())
    }

    pub(crate) fn run_watch_daemon_for_root(_canon_root: &Path) {}
}
