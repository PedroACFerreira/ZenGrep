use std::{fs::File, path::Path};

use memmap::Mmap;

/// Controls the strategy used for determining when to use memory maps.
///
/// If a searcher is called in circumstances where it is possible to use memory
/// maps, and memory maps are enabled, then it will attempt to do so if it
/// believes it will make the search faster.
///
/// By default, memory maps are disabled.
#[derive(Clone, Debug)]
pub struct MmapChoice(MmapChoiceImpl);

#[derive(Clone, Debug)]
enum MmapChoiceImpl {
    Auto,
    HeapSnapshot { max_len: usize },
    Never,
}

/// How `MmapChoice::heap_snapshot` searches a regular file.
pub(crate) enum SnapshotPlan {
    /// Copy the file, expected to hold at most `max_len` bytes, to the heap.
    Whole { max_len: usize },
    /// Search incrementally with the binary detection of a memory map.
    Stream,
}

#[inline]
pub(super) fn is_pseudo_fs(path: &Path) -> bool {
    path.starts_with("/proc")
        || path.starts_with("/sys")
        || path.starts_with("/dev")
}

impl Default for MmapChoice {
    fn default() -> MmapChoice {
        MmapChoice(MmapChoiceImpl::Never)
    }
}

impl MmapChoice {
    /// Use memory maps when they are believed to be advantageous.
    ///
    /// The heuristics used to determine whether to use a memory map or not
    /// may depend on many things, including but not limited to, file size
    /// and platform.
    ///
    /// If memory maps are unavailable or cannot be used for a specific input,
    /// then normal OS read calls are used instead.
    ///
    /// # Safety
    ///
    /// This constructor is not safe because there is no obvious way to
    /// encapsulate the safety of file backed memory maps on all platforms
    /// without simultaneously negating some or all of their benefits.
    ///
    /// The specific contract the caller is required to uphold isn't precise,
    /// but it basically amounts to something like, "the caller guarantees that
    /// the underlying file won't be mutated." This, of course, isn't feasible
    /// in many environments. However, command line tools may still decide to
    /// take the risk of, say, a `SIGBUS` occurring while attempting to read a
    /// memory map.
    pub unsafe fn auto() -> MmapChoice {
        MmapChoice(MmapChoiceImpl::Auto)
    }

    /// Never use memory maps, but copy regular files of at most `max_len`
    /// bytes on to the heap and search that copy as one contiguous slice.
    ///
    /// Results (including binary detection) are identical to a memory map of
    /// the same bytes, but a file that is truncated by another process while
    /// it is being searched cannot raise `SIGBUS`. Larger regular files are
    /// searched incrementally, but still detect binary data like a memory map
    /// does. Streams are searched as with `never`.
    pub fn heap_snapshot(max_len: usize) -> MmapChoice {
        MmapChoice(MmapChoiceImpl::HeapSnapshot { max_len })
    }

    /// Never use memory maps, no matter what. This is the default.
    pub fn never() -> MmapChoice {
        MmapChoice(MmapChoiceImpl::Never)
    }

    /// Return a memory map if memory maps are enabled and if creating a
    /// memory from the given file succeeded and if memory maps are believed
    /// to be advantageous for performance.
    ///
    /// If this does attempt to open a memory map and it fails, then `None`
    /// is returned and the corresponding error (along with the file path, if
    /// present) is logged at the debug level.
    pub(crate) fn open(
        &self,
        file: &File,
        path: Option<&Path>,
    ) -> Option<Mmap> {
        if !self.is_enabled() {
            return None;
        }
        // Never mmap pseudo-filesystems (/proc, /sys, /dev): avoids Linux
        // SELinux mmap denials on /proc/<pid>/* and device faults. Symlinked
        // or relative spellings are caught by the fstat: procfs files report
        // length 0 (an empty map would hide their contents) and devices are
        // not regular files.
        if path.is_some_and(is_pseudo_fs)
            || !file.metadata().is_ok_and(|md| md.is_file() && md.len() > 0)
        {
            return None;
        }
        if cfg!(target_os = "macos") {
            // I guess memory maps on macOS aren't great.
            //
            // See: https://github.com/BurntSushi/ripgrep/issues/36
            // See: https://github.com/BurntSushi/ripgrep/pull/3246
            return None;
        }
        // SAFETY: This is acceptable because the only way `MmapChoiceImpl` can
        // be `Auto` is if the caller invoked the `auto` constructor, which
        // is itself not safe. Thus, this is a propagation of the caller's
        // assertion that using memory maps is safe.
        match unsafe { Mmap::map(file) } {
            Ok(mmap) => {
                // Hint to the kernel that we'll read sequentially. This is
                // only available on Unix.
                #[cfg(unix)]
                if let Err(err) = mmap.advise(memmap::Advice::Sequential) {
                    if let Some(path) = path {
                        log::debug!(
                            "{}: madvise failed: {}",
                            path.display(),
                            err
                        );
                    } else {
                        log::debug!("madvise failed: {}", err);
                    }
                }
                Some(mmap)
            }
            Err(err) => {
                if let Some(path) = path {
                    log::debug!(
                        "{}: failed to open memory map: {}",
                        path.display(),
                        err
                    );
                } else {
                    log::debug!("failed to open memory map: {}", err);
                }
                None
            }
        }
    }

    /// Decides how to search `file` in place of a memory map. Returns `None`
    /// for the same inputs that are never mapped.
    pub(crate) fn snapshot_plan(
        &self,
        file: &File,
        path: Option<&Path>,
    ) -> Option<SnapshotPlan> {
        let MmapChoiceImpl::HeapSnapshot { max_len } = self.0 else {
            return None;
        };
        // Memory maps are never used on macOS (see `open`), so snapshots would
        // only make its results differ from the incremental reader's.
        if cfg!(target_os = "macos") || path.is_some_and(is_pseudo_fs) {
            return None;
        }
        let md = file.metadata().ok()?;
        if !md.is_file() || md.len() == 0 {
            return None;
        }
        Some(if md.len() <= max_len as u64 {
            SnapshotPlan::Whole { max_len }
        } else {
            SnapshotPlan::Stream
        })
    }

    /// Whether this strategy may employ memory maps or not.
    pub fn is_enabled(&self) -> bool {
        matches!(self.0, MmapChoiceImpl::Auto)
    }

    /// Whether this strategy was built by `heap_snapshot`.
    pub fn is_heap_snapshot(&self) -> bool {
        matches!(self.0, MmapChoiceImpl::HeapSnapshot { .. })
    }
}
