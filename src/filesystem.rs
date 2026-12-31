//! What the box can see: a new root made of a few pieces of the host, or of a
//! rootfs, with everything else out of reach.

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};
use nix::mount::{mount, umount2, MntFlags, MsFlags};
use nix::unistd;

/// Host folders with programs and libraries. On most systems all but /usr are
/// symlinks into it.
const SYSTEM_DIRS: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32"];

/// The parts of /etc that programs commonly need and that say little about the
/// machine or its users.
const ETC: &[&str] = &[
    "alternatives", "bash.bashrc", "bashrc", "ca-certificates", "ca-certificates.conf",
    "crypto-policies", "fonts", "inputrc", "ld.so.cache", "ld.so.conf", "ld.so.conf.d",
    "localtime", "mime.types", "nsswitch.conf", "pki", "profile", "profile.d", "protocols",
    "services", "ssl", "terminfo",
];

const RDONLY: u64 = libc::MOUNT_ATTR_RDONLY;
const NOSUID: u64 = libc::MOUNT_ATTR_NOSUID;
const NODEV: u64 = libc::MOUNT_ATTR_NODEV;
const NOEXEC: u64 = libc::MOUNT_ATTR_NOEXEC;

pub enum Root {
    /// The host's own programs, read-only, around an empty writable root.
    Host,
    /// A root filesystem folder.
    Rootfs { path: PathBuf, persist: bool },
}

pub struct Share {
    path: PathBuf,
    writable: bool,
}

/// Everything about the box's files, resolved on the host before it is built.
pub struct View {
    pub root: Root,
    pub shares: Vec<Share>,
    pub disk_bytes: u64,
    pub host_network: bool,
    pub uid: u32,
    pub gid: u32,
    pub home: &'static str,
    pub cwd: PathBuf,
}

impl Share {
    pub fn new(path: &Path, writable: bool) -> Result<Self> {
        let path = fs::canonicalize(path).with_context(|| format!("sharing {path:?}"))?;
        anyhow::ensure!(path != Path::new("/"), "sharing / would undo the box; share a folder inside it");
        for reserved in ["/proc", "/sys", "/dev"] {
            anyhow::ensure!(!path.starts_with(reserved), "{reserved} can't be shared with the box");
        }
        Ok(Self { path, writable })
    }
}

impl View {
    /// Whether the command could already see this (canonical) host path.
    pub fn shows(&self, path: &Path) -> bool {
        SYSTEM_DIRS.iter().any(|dir| path.starts_with(dir))
            || self.shares.iter().any(|share| path.starts_with(&share.path))
    }

    /// Every host path that the command can change.
    pub fn writable(&self) -> Vec<PathBuf> {
        let shares = self.shares.iter().filter(|share| share.writable).map(|share| share.path.clone());
        let rootfs = match &self.root {
            Root::Rootfs { path, persist: true } => Some(path.clone()),
            _ => None,
        };
        shares.chain(rootfs).collect()
    }

    /// Build the new root and make it `/`. Must run inside the new mount and
    /// PID namespaces, before anything untrusted does.
    pub fn enter(&self) -> Result<()> {
        // Nothing mounted from here on may show up on the host.
        mount(None::<&str>, "/", None::<&str>, MsFlags::MS_PRIVATE | MsFlags::MS_REC, None::<&str>)
            .context("making mounts private")?;

        // Work from a scratch root, with the host's at /old and the box's at
        // /new. That way nothing on the host is covered up while building.
        tmpfs("/tmp", "mode=0755")?;
        for dir in ["/tmp/old", "/tmp/new", "/tmp/lower", "/tmp/layer"] {
            fs::create_dir(dir).context("creating scratch folders")?;
        }
        unistd::pivot_root("/tmp", "/tmp/old").context("switching to the scratch root")?;
        unistd::chdir("/")?;

        match &self.root {
            Root::Host => self.build_host_root()?,
            Root::Rootfs { path, persist } => self.build_rootfs(path, *persist)?,
        }
        mount_proc_and_dev()?;

        // Outer folders first, so that a share inside another one lands on top.
        let mut shares: Vec<&Share> = self.shares.iter().collect();
        shares.sort_by_key(|share| share.path.components().count());
        for share in shares {
            let access = if share.writable { 0 } else { RDONLY };
            bind(&share.path, &share.path, access | NOSUID | NODEV)?;
        }

        umount2("/old", MntFlags::MNT_DETACH).context("detaching the host's files")?;
        unistd::chdir("/new")?;
        // Stacks the scratch root under the new one, then removes it.
        unistd::pivot_root(".", ".").context("switching to the box's root")?;
        umount2(".", MntFlags::MNT_DETACH).context("detaching the scratch root")?;

        // Stay in the same folder if it exists in the box.
        unistd::chdir(&self.cwd).or_else(|_| unistd::chdir("/")).context("entering the box's root")
    }

    fn build_host_root(&self) -> Result<()> {
        tmpfs("/new", &format!("mode=0755,size={}", self.disk_bytes))?;
        for dir in SYSTEM_DIRS.iter().map(Path::new) {
            match fs::read_link(old(dir)) {
                Ok(link) => symlink(link, new(dir))?,
                Err(_) if old(dir).is_dir() => bind(dir, dir, RDONLY | NOSUID | NODEV)?,
                Err(_) => {}
            }
        }

        let mut etc = ETC.to_vec();
        if self.host_network {
            etc.extend(["resolv.conf", "hosts"]);
        }
        for name in etc {
            let path = Path::new("/etc").join(name);
            // Often a symlink, whose target may be somewhere the box can't see.
            match resolve_in_old(&path) {
                Some(source) => bind(&source, &path, RDONLY | NOSUID | NODEV)?,
                None => tracing::debug!("{path:?} is not available"),
            }
        }
        let (uid, gid, home) = (self.uid, self.gid, self.home);
        let files = [
            ("/etc/passwd", format!("sorby:x:{uid}:{gid}::{home}:/bin/sh\nnobody:x:65534:65534::/:/bin/false\n")),
            ("/etc/group", format!("sorby:x:{gid}:\nnogroup:x:65534:\n")),
            ("/etc/hostname", format!("{}\n", crate::container::HOSTNAME)),
        ];
        for (path, text) in files {
            fs::write(target(Path::new(path), false)?, text).with_context(|| format!("writing {path}"))?;
        }
        if !self.host_network {
            // Some programs look up the machine they're on, and that shouldn't
            // look like an attempt to reach another one.
            let hosts = format!("127.0.0.1 localhost {}\n::1 localhost\n", crate::container::HOSTNAME);
            fs::write(target(Path::new("/etc/hosts"), false)?, hosts)?;
        }

        for dir in [self.home, "/tmp", "/var/tmp", "/run"] {
            target(Path::new(dir), true)?;
        }
        Ok(())
    }

    fn build_rootfs(&self, rootfs: &Path, persist: bool) -> Result<()> {
        if persist {
            return bind_at(&old(rootfs), Path::new("/new"), NOSUID | NODEV);
        }
        // Changes go to a size-capped layer in memory that vanishes on exit.
        bind_at(&old(rootfs), Path::new("/lower"), RDONLY | NOSUID | NODEV)?;
        tmpfs("/layer", &format!("mode=0755,size={}", self.disk_bytes))?;
        fs::create_dir("/layer/upper")?;
        fs::create_dir("/layer/work")?;
        mount(
            Some("overlay"),
            "/new",
            Some("overlay"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some("lowerdir=/lower,upperdir=/layer/upper,workdir=/layer/work,userxattr"),
        )
        .context("layering throwaway storage over the rootfs")?;

        if self.host_network {
            if let Ok(resolv) = fs::read(resolve_in_old(Path::new("/etc/resolv.conf")).map(|p| old(&p)).unwrap_or_default()) {
                fs::write(target(Path::new("/etc/resolv.conf"), false)?, resolv).context("copying resolv.conf")?;
            }
        }
        Ok(())
    }
}

fn mount_proc_and_dev() -> Result<()> {
    let proc = target(Path::new("/proc"), true)?;
    mount(
        Some("proc"),
        &proc,
        Some("proc"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        None::<&str>,
    )
    .context("mounting /proc")?;

    let dev = target(Path::new("/dev"), true)?;
    tmpfs(&dev, "mode=0755,size=64M")?;
    for name in ["null", "zero", "full", "random", "urandom", "tty"] {
        let path = Path::new("/dev").join(name);
        bind(&path, &path, NOSUID | NOEXEC)?;
    }
    for (name, to) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
        ("ptmx", "pts/ptmx"),
    ] {
        symlink(to, dev.join(name)).with_context(|| format!("creating /dev/{name}"))?;
    }
    fs::create_dir(dev.join("shm"))?;
    fs::create_dir(dev.join("pts"))?;
    mount(
        Some("devpts"),
        &dev.join("pts"),
        Some("devpts"),
        MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        Some("newinstance,ptmxmode=0666,mode=0620"),
    )
    .context("mounting /dev/pts")
}

fn old(path: &Path) -> PathBuf {
    under("/old", path)
}
fn new(path: &Path) -> PathBuf {
    under("/new", path)
}
fn under(root: &str, path: &Path) -> PathBuf {
    Path::new(root).join(path.strip_prefix("/").unwrap_or(path))
}

/// Follow symlinks the way the host would, although its root is at /old now.
fn resolve_in_old(path: &Path) -> Option<PathBuf> {
    let mut path = path.to_path_buf();
    'restart: for _ in 0..40 {
        let mut seen = PathBuf::from("/");
        let parts: Vec<_> = path.components().map(|c| c.as_os_str().to_owned()).skip(1).collect();
        for (i, part) in parts.iter().enumerate() {
            if part == ".." {
                seen.pop();
                continue;
            }
            seen.push(part);
            if let Ok(link) = fs::read_link(old(&seen)) {
                seen.pop();
                seen.push(link);
                seen.extend(&parts[i + 1..]);
                path = seen;
                continue 'restart;
            }
        }
        return old(&seen).exists().then_some(seen);
    }
    None
}

/// Make sure `path` exists in the box as a mount point, and return where.
///
/// A rootfs can contain anything, including symlinks that point out of it.
/// Following one here would write to the host, so refuse them.
fn target(path: &Path, is_dir: bool) -> Result<PathBuf> {
    let mut at = PathBuf::from("/new");
    let mut parts = path.components().filter(|c| matches!(c, Component::Normal(_))).peekable();
    while let Some(part) = parts.next() {
        at.push(part);
        let want_dir = is_dir || parts.peek().is_some();
        match fs::symlink_metadata(&at) {
            Ok(meta) => anyhow::ensure!(
                !meta.is_symlink() && meta.is_dir() == want_dir,
                "{path:?} can't be set up: the rootfs has a symlink or the wrong kind of file in its place"
            ),
            Err(_) if want_dir => {
                fs::create_dir(&at).with_context(|| format!("creating {path:?} in the box"))?
            }
            Err(_) => {
                fs::File::create(&at).with_context(|| format!("creating {path:?} in the box"))?;
            }
        }
    }
    Ok(at)
}

/// Show the host's `source` at `path` in the box.
fn bind(source: &Path, path: &Path, attributes: u64) -> Result<()> {
    let source = old(source);
    let at = target(path, source.is_dir())?;
    bind_at(&source, &at, attributes)
}

fn bind_at(source: &Path, at: &Path, attributes: u64) -> Result<()> {
    mount(Some(source), at, None::<&str>, MsFlags::MS_BIND | MsFlags::MS_REC, None::<&str>)
        .with_context(|| format!("mounting {source:?} at {at:?}"))?;

    // Unlike a read-only remount, this covers everything mounted below it too.
    let attr = libc::mount_attr { attr_set: attributes, attr_clr: 0, propagation: 0, userns_fd: 0 };
    let c_at = CString::new(at.as_os_str().as_bytes())?;
    // Safety: valid path and struct pointers, and the size matches the struct.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            libc::AT_FDCWD,
            c_at.as_ptr(),
            libc::AT_RECURSIVE,
            &attr,
            std::mem::size_of::<libc::mount_attr>(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("restricting {at:?} (needs Linux 5.12)"));
    }
    Ok(())
}

fn tmpfs(at: impl AsRef<Path>, options: &str) -> Result<()> {
    let at = at.as_ref();
    mount(Some("tmpfs"), at, Some("tmpfs"), MsFlags::MS_NOSUID | MsFlags::MS_NODEV, Some(options))
        .with_context(|| format!("mounting temporary storage at {at:?}"))?;
    Ok(())
}
