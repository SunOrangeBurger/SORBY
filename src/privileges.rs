//! Giving up every privilege before the user's command starts.

use std::io;

use anyhow::{Context, Result};

// linux/securebits.h: uid 0 gets no capabilities back on exec, ambient
// capabilities can't be raised, and none of that can be switched off again.
const LOCKED_SECUREBITS: libc::c_ulong = 0xEF;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Drop all capabilities for good, in this process and everything it execs.
pub fn drop_all() -> Result<()> {
    prctl(libc::PR_SET_NO_NEW_PRIVS, 1).context("setting no_new_privs")?;
    prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as _)
        .context("clearing ambient capabilities")?;
    prctl(libc::PR_SET_SECUREBITS, LOCKED_SECUREBITS).context("locking securebits")?;

    for cap in 0..64 {
        // The kernel says EINVAL for the first capability it doesn't know.
        match prctl(libc::PR_CAPBSET_DROP, cap) {
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) && cap > 0 => break,
            other => other.with_context(|| format!("dropping capability {cap}"))?,
        }
    }

    let header = CapHeader { version: 0x2008_0522, pid: 0 };
    let none = [CapData { effective: 0, permitted: 0, inheritable: 0 }; 2];
    // Safety: both structs match the kernel's v3 capset layout.
    if unsafe { libc::syscall(libc::SYS_capset, &header, none.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error()).context("clearing capabilities");
    }
    Ok(())
}

/// Hide this process's memory and environment from the command, which runs
/// under the same uid and could otherwise read them through /proc/1.
pub fn hide_from_box() -> Result<()> {
    prctl(libc::PR_SET_DUMPABLE, 0).context("making the init process unreadable")
}

/// Have the kernel kill this process as soon as its parent dies.
pub fn die_with_parent() -> Result<()> {
    prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as _).context("setting parent-death signal")
}

fn prctl(option: libc::c_int, arg: libc::c_ulong) -> io::Result<()> {
    let zero: libc::c_ulong = 0;
    // Safety: every option used in this module takes plain integers.
    if unsafe { libc::prctl(option, arg, zero, zero, zero) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
