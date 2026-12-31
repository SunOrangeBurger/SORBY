//! Reports connection attempts that skip the wall.
//!
//! These fail anyway, because the box has no network. Watching them only shows
//! what the command tried. The system call filter pauses each one, this module
//! reads where it was headed, and then the kernel carries on with it.
//!
//! That makes this a record and not a barrier: a program with two threads can
//! swap the address after it has been read. It still can't get out.

use std::io::IoSliceMut;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd};

use nix::errno::Errno;
use nix::sys::uio::{process_vm_readv, RemoteIoVec};
use nix::unistd::Pid;

mod ioctl {
    nix::ioctl_readwrite!(receive, b'!', 0, libc::seccomp_notif);
    nix::ioctl_readwrite!(respond, b'!', 1, libc::seccomp_notif_resp);
    nix::ioctl_write_ptr!(still_waiting, b'!', 2, u64);
}

/// The kernel takes at most this many messages in one sendmmsg call.
const MAX_MESSAGES: u64 = 1024;

/// Handle paused calls until the box is gone. Dropping `notifications` makes
/// the calls fail, so nothing hangs if this stops early.
pub fn serve(notifications: OwnedFd, report: impl Fn(&str)) {
    let fd = notifications.as_raw_fd();
    loop {
        // Safety: these are plain C structs, and the kernel wants this one zeroed.
        let mut call: libc::seccomp_notif = unsafe { zeroed() };
        match unsafe { ioctl::receive(fd, &mut call) } {
            Ok(_) => {}
            // The caller was killed or interrupted first.
            Err(Errno::ENOENT | Errno::EINTR) => continue,
            Err(_) => return,
        }
        let targets = targets(&call);
        // If the caller has died, its PID may belong to another process by now,
        // and so may the memory that was just read.
        if unsafe { ioctl::still_waiting(fd, &call.id) }.is_err() {
            continue;
        }
        for target in targets {
            report(&target);
        }
        let mut response: libc::seccomp_notif_resp = unsafe { zeroed() };
        response.id = call.id;
        response.flags = libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32;
        let _ = unsafe { ioctl::respond(fd, &mut response) };
    }
}

/// Where a paused call is headed, leaving out the box's own loopback.
fn targets(call: &libc::seccomp_notif) -> Vec<String> {
    let pid = Pid::from_raw(call.pid as i32);
    let args = call.data.args;
    let addresses = match i64::from(call.data.nr) {
        libc::SYS_connect => vec![(args[1], args[2])],
        libc::SYS_sendto => vec![(args[4], args[5])],
        libc::SYS_sendmsg => message_address(pid, args[1]).into_iter().collect(),
        libc::SYS_sendmmsg => (0..(args[2] & 0xffff_ffff).min(MAX_MESSAGES))
            .map_while(|i| message_address(pid, args[1].wrapping_add(i * size_of::<libc::mmsghdr>() as u64)))
            .collect(),
        _ => Vec::new(),
    };
    let mut targets: Vec<_> = addresses
        .into_iter()
        .filter(|&(address, _)| address != 0)
        .filter_map(|(address, len)| {
            let len = (len & 0xffff_ffff).min(size_of::<libc::sockaddr_in6>() as u64) as usize;
            match read(pid, address, len) {
                Some(bytes) => outside(&bytes),
                None => Some("unknown".to_string()),
            }
        })
        .collect();
    targets.dedup();
    targets
}

/// The address and its length from a `msghdr`.
fn message_address(pid: Pid, header: u64) -> Option<(u64, u64)> {
    // `msg_name`, a pointer, then `msg_namelen`, 32 bits.
    let bytes = read(pid, header, 12)?;
    Some((
        u64::from_ne_bytes(bytes[..8].try_into().ok()?),
        u32::from_ne_bytes(bytes[8..].try_into().ok()?).into(),
    ))
}

/// Reads a `sockaddr`. `None` if it isn't an internet address outside the box.
fn outside(bytes: &[u8]) -> Option<String> {
    let family = u16::from_ne_bytes(bytes.get(..2)?.try_into().ok()?);
    let port = u16::from_be_bytes(bytes.get(2..4)?.try_into().ok()?);
    let ip: IpAddr = match i32::from(family) {
        libc::AF_INET => Ipv4Addr::from(<[u8; 4]>::try_from(bytes.get(4..8)?).ok()?).into(),
        libc::AF_INET6 => Ipv6Addr::from(<[u8; 16]>::try_from(bytes.get(8..24)?).ok()?).into(),
        _ => return None,
    };
    let ip = ip.to_canonical();
    // The kernel takes the unspecified address to mean loopback.
    (!ip.is_loopback() && !ip.is_unspecified()).then(|| SocketAddr::new(ip, port).to_string())
}

fn read(pid: Pid, address: u64, len: usize) -> Option<Vec<u8>> {
    let mut bytes = vec![0; len];
    let remote = [RemoteIoVec { base: address as usize, len }];
    let got = process_vm_readv(pid, &mut [IoSliceMut::new(&mut bytes)], &remote).ok()?;
    (got == len).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_addresses_outside_the_box_count() {
        let v4 = |ip: [u8; 4]| [&(libc::AF_INET as u16).to_ne_bytes()[..], &[1, 187], &ip, &[0; 8]].concat();
        let v6 = |ip: &str| {
            let ip: Ipv6Addr = ip.parse().unwrap();
            [&(libc::AF_INET6 as u16).to_ne_bytes()[..], &[1, 187], &[0; 4], &ip.octets(), &[0; 4]].concat()
        };
        assert_eq!(outside(&v4([1, 1, 1, 1])).as_deref(), Some("1.1.1.1:443"));
        assert_eq!(outside(&v6("2606:4700::1111")).as_deref(), Some("[2606:4700::1111]:443"));
        assert_eq!(outside(&v6("::ffff:1.1.1.1")).as_deref(), Some("1.1.1.1:443"));
        for local in [v4([127, 0, 0, 1]), v4([0; 4]), v6("::1"), v6("::ffff:127.0.0.1"), vec![0; 16], vec![]] {
            assert_eq!(outside(&local), None);
        }
    }
}
