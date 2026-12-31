//! Cgroups v2 resource limiting. All of this is plain file I/O against
//! cgroupfs — no special crate needed, which is the whole appeal of v2's
//! unified hierarchy.
//!
//! Any limit that can't be set is an error, never a warning: the box must not
//! start without the limits it was asked for.

use std::fs;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result};
use nix::unistd::{Pid, Uid};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const SCOPED_ENV: &str = "SORBY_IN_SCOPE";

pub struct Limits {
    pub memory: u64,
    /// Fraction of one core, e.g. 0.2 == 20%.
    pub cpu: Option<f64>,
    pub pids: u64,
}

/// The box's cgroup. Dropping it kills whatever is still inside.
pub struct Cgroup {
    dir: PathBuf,
}

impl Cgroup {
    pub fn create(limits: &Limits) -> Result<Self> {
        anyhow::ensure!(
            Path::new(CGROUP_ROOT).join("cgroup.controllers").exists(),
            "this system doesn't use cgroups v2, so limits can't be enforced \
             (--no-limits runs without them)"
        );
        let parent = if Uid::effective().is_root() {
            PathBuf::from(CGROUP_ROOT)
        } else {
            delegated_cgroup()?
        };

        let mut wanted = vec!["memory", "pids"];
        if limits.cpu.is_some() {
            wanted.push("cpu");
        }
        for controller in &wanted {
            // Often already on, or refused although it is on. What counts is
            // whether the box's cgroup gets the controller's files, below.
            if let Err(e) = fs::write(parent.join("cgroup.subtree_control"), format!("+{controller}")) {
                tracing::debug!("enabling the {controller} controller in {parent:?}: {e}");
            }
        }

        let dir = parent.join(format!("sorby_{}", std::process::id()));
        fs::create_dir(&dir).with_context(|| format!("creating cgroup {dir:?}"))?;
        let cgroup = Self { dir };
        for controller in &wanted {
            anyhow::ensure!(
                cgroup.dir.join(format!("{controller}.max")).exists(),
                "the {controller} limit isn't available to you on this system; \
                 try sudo, or --no-limits to run without limits"
            );
        }

        cgroup.set("memory.max", limits.memory)?;
        // Without this, a host with swap (e.g. Fedora's default zram) pushes
        // the box's memory there instead of enforcing the limit. The file is
        // missing on kernels without swap accounting.
        if cgroup.dir.join("memory.swap.max").exists() {
            cgroup.set("memory.swap.max", 0)?;
        }
        cgroup.set("pids.max", limits.pids)?;
        if let Some(cpu) = limits.cpu {
            let period_us = 100_000;
            let quota_us = (cpu * period_us as f64).round() as u64;
            cgroup.set("cpu.max", format!("{quota_us} {period_us}"))?;
        }
        Ok(cgroup)
    }

    pub fn add(&self, pid: Pid) -> Result<()> {
        self.set("cgroup.procs", pid)
    }

    /// Whether the kernel killed something in the box for using too much memory.
    pub fn hit_memory_limit(&self) -> bool {
        self.event("memory.events", "oom_kill") > 0
    }

    /// Whether the box was refused a new process or thread.
    pub fn hit_pids_limit(&self) -> bool {
        self.event("pids.events", "max") > 0
    }

    fn event(&self, file: &str, key: &str) -> u64 {
        let text = fs::read_to_string(self.dir.join(file)).unwrap_or_default();
        text.lines()
            .filter_map(|line| line.split_once(' '))
            .find(|(k, _)| *k == key)
            .and_then(|(_, v)| v.trim().parse().ok())
            .unwrap_or(0)
    }

    fn set(&self, file: &str, value: impl ToString) -> Result<()> {
        let value = value.to_string();
        fs::write(self.dir.join(file), &value).with_context(|| format!("setting {file} to {value}"))
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        let _ = fs::write(self.dir.join("cgroup.kill"), "1");
        // The directory stays busy until the last process is fully gone.
        for _ in 0..100 {
            match fs::remove_dir(&self.dir) {
                Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    return tracing::warn!("could not remove cgroup {:?}: {e}", self.dir)
                }
                _ => return,
            }
        }
        tracing::warn!("cgroup {:?} is still busy", self.dir);
    }
}

/// Without root, systemd has to hand us a cgroup we may manage. Restart SORBY
/// inside such a scope, then use that scope.
fn delegated_cgroup() -> Result<PathBuf> {
    if std::env::var_os(SCOPED_ENV).is_none() {
        anyhow::ensure!(
            std::env::var_os("XDG_RUNTIME_DIR").is_some() || std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some(),
            "setting limits without sudo needs a systemd login session, and there isn't one here; \
             try sudo, or --no-limits to run without limits"
        );
        let exe = std::env::current_exe().context("finding SORBY's own binary")?;
        let error = Command::new("systemd-run")
            .args(["--user", "--scope", "--quiet", "--collect", "--property=Delegate=yes", "--"])
            .arg(exe)
            .args(std::env::args_os().skip(1))
            .env(SCOPED_ENV, "1")
            .exec();
        return Err(error).context(
            "limits need systemd-run when SORBY isn't run with sudo \
             (--no-limits runs without them)",
        );
    }

    let own = fs::read_to_string("/proc/self/cgroup").context("reading our own cgroup")?;
    let path = own.lines().find_map(|l| l.strip_prefix("0::/")).context("not in a v2 cgroup")?;
    let scope = Path::new(CGROUP_ROOT).join(path);
    // A cgroup can't both hold processes and hand controllers to children, so
    // step aside into a child of our own.
    let supervisor = scope.join("supervisor");
    fs::create_dir(&supervisor).with_context(|| format!("creating cgroup {supervisor:?}"))?;
    fs::write(supervisor.join("cgroup.procs"), std::process::id().to_string())
        .context("moving SORBY into its own cgroup")?;
    Ok(scope)
}

/// Parses sizes like "50M", "1.5G", "2048K", or a plain byte count into bytes.
pub(crate) fn parse_size_to_bytes(s: &str) -> Result<u64> {
    let s = s.trim();
    anyhow::ensure!(!s.is_empty(), "empty size string");

    let (num_part, multiplier) = match s.chars().last().unwrap().to_ascii_uppercase() {
        'G' => (&s[..s.len() - 1], 1024u64.pow(3)),
        'M' => (&s[..s.len() - 1], 1024u64.pow(2)),
        'K' => (&s[..s.len() - 1], 1024u64),
        'B' => (&s[..s.len() - 1], 1u64),
        c if c.is_ascii_digit() => (s, 1u64),
        c => anyhow::bail!("unrecognized size suffix '{c}' in {s:?}"),
    };

    let value: f64 = num_part
        .parse()
        .with_context(|| format!("invalid numeric size {num_part:?}"))?;
    anyhow::ensure!(value.is_finite() && value > 0.0, "size must be positive");

    Ok((value * multiplier as f64) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_megabytes() {
        assert_eq!(parse_size_to_bytes("50M").unwrap(), 50 * 1024 * 1024);
    }

    #[test]
    fn parses_gigabytes_fractional() {
        assert_eq!(parse_size_to_bytes("1.5G").unwrap(), (1.5 * 1024f64.powi(3)) as u64);
    }

    #[test]
    fn parses_bare_bytes() {
        assert_eq!(parse_size_to_bytes("2048").unwrap(), 2048);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_size_to_bytes("nope").is_err());
    }
}
