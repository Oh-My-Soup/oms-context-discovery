//! Cross-platform workstation environment facts (OS, arch, CPU, RAM, and Linux cgroup v1/v2
//! limits) rendered into `<workstation>` (`[P0-13]`).
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`) with pure integer formatting for cross-platform
//! determinism and cache stability.

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    thread,
};

use oms_platform_fs_safe::validate_relative_path;
use serde::{Deserialize, Serialize};

/// cgroup v1 reports "unlimited" as a page-counter value at or above `2^60`.
const CGROUP_V1_UNLIMITED: u64 = 1u64 << 60;

/// Maximum bytes read from `/proc` or `/sys/fs/cgroup` metadata files (`CS-37`).
const MAX_SYSFS_READ_BYTES: usize = 16 * 1024;

/// Kernel-enforced cgroup resource limits on Linux containers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupLimits {
    /// Enforced memory limit in bytes, if finite.
    pub memory_bytes: Option<u64>,
    /// Enforced CPU quota in millicores (`1_000` = 1.0 core, `1_500` = 1.5 cores).
    pub cpu_millicores: Option<u64>,
}

/// Workstation environment facts rendered into the dynamic `<project-context>` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentFacts {
    /// Operating system name and release (e.g. `"linux 6.12.0"` or `"macos"`).
    pub os: String,
    /// CPU architecture (e.g. `"x86_64"`, `"aarch64"`).
    pub arch: String,
    /// Host logical CPU count, if available.
    pub host_cpu_cores: Option<usize>,
    /// Host total RAM in bytes, if available.
    pub host_memory_bytes: Option<u64>,
    /// Tightest cgroup v1/v2 limits active for this process, if any.
    pub cgroup_limits: CgroupLimits,
}

/// One key/value line rendered inside `<workstation>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentEntry {
    /// Display label (e.g. `"OS"`, `"Arch"`, `"CPU"`, `"RAM"`, `"Memory limit"`, `"CPU limit"`).
    pub label: String,
    /// Formatted value.
    pub value: String,
}

impl EnvironmentFacts {
    /// Collect workstation environment facts from the current host (safe, non-panicking).
    pub fn collect_current() -> Self {
        let os_release = read_os_release();
        let os = match os_release {
            Some(release) => format!("{} {release}", std::env::consts::OS),
            None => std::env::consts::OS.to_owned(),
        };
        let arch = std::env::consts::ARCH.to_owned();
        let host_cpu_cores = thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .ok();
        let host_memory_bytes = read_host_memory_bytes();
        let cgroup_limits = if cfg!(target_os = "linux") {
            read_cgroup_limits_from_root(Path::new("/"))
        } else {
            CgroupLimits::default()
        };

        Self {
            os,
            arch,
            host_cpu_cores,
            host_memory_bytes,
            cgroup_limits,
        }
    }

    /// Render workstation facts into deterministic `<workstation>` entries.
    pub fn to_entries(&self) -> Vec<EnvironmentEntry> {
        let mut entries = vec![
            EnvironmentEntry {
                label: "OS".to_owned(),
                value: self.os.clone(),
            },
            EnvironmentEntry {
                label: "Arch".to_owned(),
                value: self.arch.clone(),
            },
        ];

        if let Some(cpus) = self.host_cpu_cores {
            entries.push(EnvironmentEntry {
                label: "CPU".to_owned(),
                value: format!("{cpus} {}", if cpus == 1 { "core" } else { "cores" }),
            });
        }

        if let Some(ram) = self.host_memory_bytes {
            entries.push(EnvironmentEntry {
                label: "RAM".to_owned(),
                value: format_bytes(ram),
            });
        }

        if let Some(limit_bytes) = self.cgroup_limits.memory_bytes {
            let tighter_than_host = self
                .host_memory_bytes
                .is_none_or(|host_ram| limit_bytes < host_ram);
            if tighter_than_host {
                let host_note = self.host_memory_bytes.map_or_else(
                    || "cgroup".to_owned(),
                    |host_ram| format!("cgroup; host has {}", format_bytes(host_ram)),
                );
                entries.push(EnvironmentEntry {
                    label: "Memory limit".to_owned(),
                    value: format!("{} ({host_note})", format_bytes(limit_bytes)),
                });
            }
        }

        if let Some(limit_milli) = self.cgroup_limits.cpu_millicores {
            let host_milli = self
                .host_cpu_cores
                .and_then(|cpus| u64::try_from(cpus).ok())
                .map(|cpus| cpus.saturating_mul(1_000));
            let tighter_than_host = host_milli.is_none_or(|host| limit_milli < host);
            if tighter_than_host {
                let host_note = self.host_cpu_cores.map_or_else(
                    || "cgroup quota".to_owned(),
                    |host_cpus| format!("cgroup quota; host has {host_cpus}"),
                );
                entries.push(EnvironmentEntry {
                    label: "CPU limit".to_owned(),
                    value: format!("{} ({host_note})", format_millicores(limit_milli)),
                });
            }
        }

        entries
    }
}

/// Read Linux cgroup v1 and v2 memory/CPU limits relative to `root` (`/` in production, or a
/// synthetic fixture directory in cross-platform unit tests).
pub fn read_cgroup_limits_from_root(root: &Path) -> CgroupLimits {
    let membership_path = root.join("proc").join("self").join("cgroup");
    let Some(membership) = read_bounded_sysfs_text(&membership_path) else {
        return CgroupLimits::default();
    };

    let mount = root.join("sys").join("fs").join("cgroup");
    let mut memory_bytes: Option<u64> = None;
    let mut cpu_millicores: Option<u64> = None;

    for line in membership.lines() {
        let mut parts = line.splitn(3, ':');
        let _hierarchy = parts.next();
        let Some(controllers) = parts.next() else {
            continue;
        };
        let Some(cgroup_path) = parts.next() else {
            continue;
        };

        if controllers.is_empty() {
            // cgroup v2 unified hierarchy.
            for dir in cgroup_ancestry(&mount, cgroup_path) {
                let mem = read_bounded_sysfs_text(&dir.join("memory.max"))
                    .as_deref()
                    .and_then(parse_unsigned_u64);
                memory_bytes = tighter(memory_bytes, mem);

                let cpu = read_bounded_sysfs_text(&dir.join("cpu.max"))
                    .as_deref()
                    .and_then(parse_v2_cpu_max_millicores);
                cpu_millicores = tighter(cpu_millicores, cpu);
            }
            continue;
        }

        if !is_safe_cgroup_component(controllers) {
            continue;
        }
        let names: Vec<&str> = controllers.split(',').collect();
        if names.contains(&"memory") {
            let v1_root = resolve_v1_mount(&mount, controllers, "memory");
            for dir in cgroup_ancestry(&v1_root, cgroup_path) {
                let mem = read_bounded_sysfs_text(&dir.join("memory.limit_in_bytes"))
                    .as_deref()
                    .and_then(parse_unsigned_u64)
                    .filter(|limit| *limit < CGROUP_V1_UNLIMITED);
                memory_bytes = tighter(memory_bytes, mem);
            }
        }
        if names.contains(&"cpu") {
            let v1_root = resolve_v1_mount(&mount, controllers, "cpu");
            for dir in cgroup_ancestry(&v1_root, cgroup_path) {
                let quota = read_bounded_sysfs_text(&dir.join("cpu.cfs_quota_us"))
                    .as_deref()
                    .and_then(parse_unsigned_u64);
                let period = read_bounded_sysfs_text(&dir.join("cpu.cfs_period_us"))
                    .as_deref()
                    .and_then(parse_unsigned_u64);
                if let (Some(quota_us), Some(period_us)) = (quota, period) {
                    cpu_millicores =
                        tighter(cpu_millicores, compute_millicores(quota_us, period_us));
                }
            }
        }
    }

    CgroupLimits {
        memory_bytes,
        cpu_millicores,
    }
}

/// Format a byte count into a human-readable IEC unit string (`B`, `KiB`, `MiB`, `GiB`).
pub fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;

    if bytes >= GIB {
        format_scaled_tenths(bytes, GIB, "GiB")
    } else if bytes >= MIB {
        format_scaled_tenths(bytes, MIB, "MiB")
    } else if bytes >= KIB {
        format_scaled_tenths(bytes, KIB, "KiB")
    } else {
        format!("{bytes} B")
    }
}

fn format_scaled_tenths(value: u64, unit: u64, suffix: &str) -> String {
    let tenths = u128::from(value)
        .saturating_mul(10)
        .checked_div(u128::from(unit))
        .unwrap_or(0);
    let whole = tenths.checked_div(10).unwrap_or(0);
    let frac = tenths.checked_rem(10).unwrap_or(0);
    if frac == 0 {
        format!("{whole} {suffix}")
    } else {
        format!("{whole}.{frac} {suffix}")
    }
}

/// Format CPU millicores (e.g. `1_000` -> `"1 core"`, `1_500` -> `"1.5 cores"`).
pub fn format_millicores(millicores: u64) -> String {
    let hundredths = millicores.saturating_add(5).checked_div(10).unwrap_or(0);
    let whole = hundredths.checked_div(100).unwrap_or(0);
    let frac = hundredths.checked_rem(100).unwrap_or(0);
    let label = if whole == 1 && frac == 0 {
        "core"
    } else {
        "cores"
    };
    if frac == 0 {
        format!("{whole} {label}")
    } else if frac.checked_rem(10) == Some(0) {
        let tenth = frac.checked_div(10).unwrap_or(0);
        format!("{whole}.{tenth} {label}")
    } else {
        format!("{whole}.{frac:02} {label}")
    }
}

fn is_safe_cgroup_component(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.contains('/')
        && !raw.contains('\\')
        && !raw.contains('\0')
        && !raw.contains("..")
        && raw != "."
        && matches!(validate_relative_path(raw), Ok(components) if components.len() == 1)
}

fn resolve_v1_mount(mount: &Path, controllers: &str, name: &str) -> PathBuf {
    if is_safe_cgroup_component(controllers) {
        let joint = mount.join(controllers);
        if joint.is_dir() {
            return joint;
        }
    }
    mount.join(name)
}

fn cgroup_ancestry(mount: &Path, cgroup_path: &str) -> Vec<PathBuf> {
    let mut segments: Vec<&str> = Vec::new();
    for segment in cgroup_path.trim().split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            normal if is_safe_cgroup_component(normal) => segments.push(normal),
            _ => return Vec::new(),
        }
    }

    let mut dirs = Vec::with_capacity(segments.len().saturating_add(1));
    loop {
        let mut dir = mount.to_path_buf();
        for segment in &segments {
            dir.push(segment);
        }
        dirs.push(dir);
        if segments.pop().is_none() {
            break;
        }
    }
    dirs
}

fn parse_unsigned_u64(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

fn parse_v2_cpu_max_millicores(raw: &str) -> Option<u64> {
    let mut parts = raw.split_whitespace();
    let quota = parse_unsigned_u64(parts.next()?)?;
    let period = parse_unsigned_u64(parts.next()?)?;
    compute_millicores(quota, period)
}

fn compute_millicores(quota: u64, period: u64) -> Option<u64> {
    if period == 0 {
        return None;
    }
    let scaled = u128::from(quota)
        .saturating_mul(1_000)
        .checked_div(u128::from(period))?;
    u64::try_from(scaled).ok().filter(|value| *value > 0)
}

fn tighter(current: Option<u64>, next: Option<u64>) -> Option<u64> {
    match (current, next) {
        (Some(existing), Some(candidate)) => Some(existing.min(candidate)),
        (None, Some(candidate)) => Some(candidate),
        (Some(existing), None) => Some(existing),
        (None, None) => None,
    }
}

fn read_os_release() -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    read_bounded_sysfs_text(Path::new("/proc/sys/kernel/osrelease"))
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

fn read_host_memory_bytes() -> Option<u64> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let text = read_bounded_sysfs_text(Path::new("/proc/meminfo"))?;
    parse_linux_meminfo_total_bytes(&text)
}

/// Parse `MemTotal:` (in KiB) from Linux `/proc/meminfo` text.
pub fn parse_linux_meminfo_total_bytes(meminfo: &str) -> Option<u64> {
    for line in meminfo.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let kib = rest
            .split_whitespace()
            .next()
            .and_then(parse_unsigned_u64)?;
        return Some(kib.saturating_mul(1024));
    }
    None
}

fn read_bounded_sysfs_text(path: &Path) -> Option<String> {
    let file = File::open(path).ok()?;
    let limit = u64::try_from(MAX_SYSFS_READ_BYTES).unwrap_or(16 * 1024);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).ok()?;
    String::from_utf8(bytes).ok()
}
