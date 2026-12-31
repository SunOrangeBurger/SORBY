//! Namespaces, and which host user the box runs as.

use std::fs;
use std::io;

use anyhow::{Context, Result};
use nix::sched::{unshare, CloneFlags};
use nix::unistd::{self, Gid, Pid, Uid};

/// The host user the command really runs as, and the uid it sees itself as.
#[derive(Clone, Copy)]
pub struct Identity {
    host_uid: Uid,
    host_gid: Gid,
    pub inside_uid: u32,
    pub inside_gid: u32,
}

impl Identity {
    /// Never root on the host: under sudo it is the user who called sudo, and
    /// for a real root login it is `nobody`.
    pub fn pick(root_inside: bool) -> Self {
        let (host_uid, host_gid) = if Uid::effective().is_root() {
            let id = |name: &str| {
                std::env::var(name).ok().and_then(|v| v.parse::<u32>().ok()).filter(|&id| id != 0)
            };
            match (id("SUDO_UID"), id("SUDO_GID")) {
                (Some(uid), Some(gid)) => (Uid::from_raw(uid), Gid::from_raw(gid)),
                _ => (Uid::from_raw(65534), Gid::from_raw(65534)),
            }
        } else {
            (Uid::effective(), Gid::effective())
        };
        let (inside_uid, inside_gid) =
            if root_inside { (0, 0) } else { (host_uid.as_raw(), host_gid.as_raw()) };
        Self { host_uid, host_gid, inside_uid, inside_gid }
    }

    /// Box side, step 1: enter a user namespace, where this process may set up
    /// the other namespaces without being root on the host.
    pub fn enter_user_namespace(&self) -> Result<()> {
        if Uid::effective().is_root() {
            unistd::setgroups(&[]).context("dropping root's groups")?;
        }
        unshare(CloneFlags::CLONE_NEWUSER)
            .context("creating a user namespace (they may be disabled on this system)")
    }

    /// Host side, step 2: map exactly one user and group into the namespace.
    pub fn write_maps(&self, pid: Pid) -> Result<()> {
        // Without privileges, the kernel only accepts a gid map once
        // setgroups is off.
        fs::write(format!("/proc/{pid}/setgroups"), "deny").context("disabling setgroups")?;
        fs::write(format!("/proc/{pid}/uid_map"), format!("{} {} 1", self.inside_uid, self.host_uid))
            .context("writing uid_map")?;
        fs::write(format!("/proc/{pid}/gid_map"), format!("{} {} 1", self.inside_gid, self.host_gid))
            .context("writing gid_map")
    }

    /// Box side, step 3: become the mapped user.
    pub fn assume(&self) -> Result<()> {
        let (uid, gid) = (Uid::from_raw(self.inside_uid), Gid::from_raw(self.inside_gid));
        unistd::setresgid(gid, gid, gid).context("switching group")?;
        unistd::setresuid(uid, uid, uid).context("switching user")
    }
}

/// Unshare everything else. Processes forked after this are in the new PID
/// namespace; the caller itself stays outside it.
pub fn enter_box_namespaces(private_network: bool) -> Result<()> {
    let mut flags = CloneFlags::CLONE_NEWPID
        | CloneFlags::CLONE_NEWNS
        | CloneFlags::CLONE_NEWUTS
        | CloneFlags::CLONE_NEWIPC
        | CloneFlags::CLONE_NEWCGROUP;
    if private_network {
        flags |= CloneFlags::CLONE_NEWNET;
    }
    unshare(flags).with_context(|| {
        let restricted = fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .is_ok_and(|v| v.trim() == "1");
        if restricted {
            "creating namespaces (this system's AppArmor settings only allow it with sudo; \
             SORBY still runs the command as you, not as root)"
        } else {
            "creating namespaces"
        }
    })?;
    if private_network {
        bring_up_loopback().context("bringing up the box's own loopback")?;
    }
    Ok(())
}

/// A new network namespace has only a loopback device, switched off. Many
/// programs talk to themselves over localhost, so switch it on.
fn bring_up_loopback() -> io::Result<()> {
    // Safety: `req` is a valid, zeroed ifreq naming "lo", and the socket is closed below.
    unsafe {
        let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if sock < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut req: libc::ifreq = std::mem::zeroed();
        req.ifr_name[0] = b'l' as _;
        req.ifr_name[1] = b'o' as _;
        req.ifr_ifru.ifru_flags = (libc::IFF_UP | libc::IFF_RUNNING) as _;
        let rc = libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &req);
        let err = io::Error::last_os_error();
        libc::close(sock);
        if rc < 0 { Err(err) } else { Ok(()) }
    }
}
