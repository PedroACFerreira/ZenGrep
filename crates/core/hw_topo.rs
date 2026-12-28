/*!
CPU and cache topology used to size intra-file worker pools and read buffers.

Every probe runs at most once per process and falls back to a safe default when
the platform does not expose the answer.
*/

use std::sync::OnceLock;

/// CPUs this process may use: the affinity mask, further limited by any cgroup
/// CPU quota (`docker --cpus`, Kubernetes limits).
fn logical_cpus() -> usize {
    let cpus = ignore::types::available_parallelism();
    #[cfg(target_os = "linux")]
    if let Some(quota) = linux::cgroup_quota_cpus() {
        return cpus.min(quota);
    }
    cpus
}

/// Physical cores available to this process.
///
/// Processes limited to one or two CPUs keep all of them: two hyperthreads
/// still beat one when half of the work is waiting on memory.
pub(crate) fn physical_cores() -> usize {
    static CORES: OnceLock<usize> = OnceLock::new();
    *CORES.get_or_init(|| {
        let logical = logical_cpus();
        if logical <= 2 {
            return logical.max(1);
        }
        #[cfg(target_os = "linux")]
        let cores = linux::physical_cores();
        #[cfg(target_os = "macos")]
        let cores = macos_sysctl(c"hw.physicalcpu");
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let cores = None;
        cores.unwrap_or(logical).clamp(2, logical)
    })
}

/// Default worker ceiling for searching one large file.
pub(crate) fn default_intra_file_threads() -> usize {
    physical_cores().clamp(1, 32)
}

/// Size in bytes of the L2 cache serving one core.
#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
pub(crate) fn l2_cache_bytes() -> usize {
    static BYTES: OnceLock<usize> = OnceLock::new();
    *BYTES.get_or_init(|| {
        #[cfg(target_os = "linux")]
        let (found, fallback) = (linux::l2_cache_bytes(), 512 * 1024);
        #[cfg(target_os = "macos")]
        let (found, fallback) = (macos_sysctl(c"hw.l2cachesize"), 1024 * 1024);
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let (found, fallback) = (None, 512 * 1024);
        found.unwrap_or(fallback)
    })
}

#[cfg(target_os = "macos")]
fn macos_sysctl(name: &std::ffi::CStr) -> Option<usize> {
    // Integer sysctls are 4 or 8 bytes wide; both decode from a zeroed
    // little-endian u64.
    let mut value = 0u64;
    let mut len = std::mem::size_of::<u64>();
    // SAFETY: `value` is writable for `len` bytes and `name` ends in NUL.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&raw mut value).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && value > 0).then_some(value as usize)
}

#[cfg(any(target_os = "linux", test))]
mod parse {
    /// Expands a kernel CPU list such as `0,16` or `0-3,8-11`.
    pub(super) fn cpu_list(s: &str) -> impl Iterator<Item = usize> + '_ {
        s.trim()
            .split(',')
            .filter_map(|part| {
                let (lo, hi) = part.split_once('-').unwrap_or((part, part));
                Some(lo.parse::<usize>().ok()?..=hi.parse::<usize>().ok()?)
            })
            .flatten()
    }

    /// Parses a sysfs cache size such as `1024K` or `2M`.
    pub(super) fn cache_size(s: &str) -> Option<usize> {
        let s = s.trim();
        let digits = s.trim_end_matches(|c: char| !c.is_ascii_digit());
        let unit = match &s[digits.len()..] {
            "" => 1,
            "K" => 1 << 10,
            "M" => 1 << 20,
            _ => return None,
        };
        digits.parse::<usize>().ok()?.checked_mul(unit).filter(|&n| n > 0)
    }

    /// Converts cgroup v2 `cpu.max` (`<quota> <period>`) to whole CPUs.
    pub(super) fn cpu_max(s: &str) -> Option<usize> {
        let (quota, period) = s.trim().split_once(' ')?;
        let quota = quota.parse::<u64>().ok()?;
        let period = period.parse::<u64>().ok().filter(|&p| p > 0)?;
        Some(quota.div_ceil(period).max(1) as usize)
    }

    /// Cores behind the CPUs in `allowed`, given the hyperthread siblings of
    /// one full-size core and any single-threaded efficiency cores.
    pub(super) fn cores(
        allowed: impl Iterator<Item = usize> + Clone,
        siblings: &str,
        efficiency: &str,
    ) -> usize {
        let is_allowed = |cpu: &usize| allowed.clone().any(|a| a == *cpu);
        let smt = cpu_list(siblings).filter(is_allowed).count().max(1);
        let small = cpu_list(efficiency).filter(is_allowed).count();
        small + (allowed.clone().count() - small).div_ceil(smt)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::Read;

    use super::parse;

    /// Reads a one-line kernel file without sizing it first.
    fn read_small(path: &str) -> Option<String> {
        let mut buf = [0u8; 256];
        let n = std::fs::File::open(path).ok()?.read(&mut buf).ok()?;
        std::str::from_utf8(&buf[..n]).ok().map(str::to_owned)
    }

    /// The quota of the cgroup mounted at the root, which inside a container
    /// is the container's own. The file does not exist on the host's root.
    pub(super) fn cgroup_quota_cpus() -> Option<usize> {
        parse::cpu_max(&read_small("/sys/fs/cgroup/cpu.max")?)
    }

    pub(super) fn physical_cores() -> Option<usize> {
        // SAFETY: an all-zero `cpu_set_t` is a valid empty set.
        let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        // SAFETY: `set` is writable for the size given.
        let rc = unsafe {
            libc::sched_getaffinity(0, std::mem::size_of_val(&set), &mut set)
        };
        if rc != 0 {
            return None;
        }
        let allowed = (0..libc::CPU_SETSIZE as usize)
            // SAFETY: every index is below `CPU_SETSIZE`.
            .filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &set) })
            .collect::<Vec<_>>();
        let first = *allowed.first()?;
        let siblings = read_small(&format!(
            "/sys/devices/system/cpu/cpu{first}/topology/thread_siblings_list"
        ))?;
        // Present only on hybrid Intel CPUs.
        let efficiency =
            read_small("/sys/devices/cpu_atom/cpus").unwrap_or_default();
        Some(parse::cores(allowed.iter().copied(), &siblings, &efficiency))
    }

    pub(super) fn l2_cache_bytes() -> Option<usize> {
        parse::cache_size(&read_small(
            "/sys/devices/system/cpu/cpu0/cache/index2/size",
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn counts_cores_behind_the_allowed_cpus() {
        // 16 cores / 32 threads, whole machine and one thread per core.
        assert_eq!(parse::cores(0..32, "0,16\n", ""), 16);
        assert_eq!(parse::cores(0..16, "0,16\n", ""), 16);
        // No SMT, and four threads per core.
        assert_eq!(parse::cores(0..64, "0\n", ""), 64);
        assert_eq!(parse::cores(0..64, "0-3\n", ""), 16);
        // Hybrid: 8 hyperthreaded cores plus 16 efficiency cores.
        assert_eq!(parse::cores(0..32, "0-1\n", "16-31\n"), 24);
        assert_eq!(parse::cores(16..32, "16\n", "16-31\n"), 16);
    }

    #[test]
    fn parses_kernel_values() {
        assert_eq!(parse::cache_size("1024K\n"), Some(1 << 20));
        assert_eq!(parse::cache_size("2M"), Some(2 << 20));
        assert_eq!(parse::cache_size("0K"), None);
        assert_eq!(parse::cache_size("junk"), None);
        assert_eq!(parse::cpu_max("max 100000\n"), None);
        assert_eq!(parse::cpu_max("150000 100000\n"), Some(2));
        assert_eq!(parse::cpu_max("50000 100000\n"), Some(1));
    }

    #[test]
    fn defaults_stay_in_range() {
        let logical = super::logical_cpus();
        let threads = super::default_intra_file_threads();
        assert!(threads >= logical.min(2) && threads <= logical.min(32));
        assert!(super::l2_cache_bytes() >= 64 * 1024);
    }
}
