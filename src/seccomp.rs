//! System call filter, written directly as BPF.
//!
//! It is a denylist, because "any app" has to keep working, with one
//! allowlist-like rule: system calls newer than this file are refused too.

use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

use anyhow::{Context, Result};
use libc::{
    c_long, sock_filter, sock_fprog, BPF_ABS, BPF_ALU, BPF_AND, BPF_JEQ, BPF_JGT, BPF_JMP, BPF_JSET, BPF_K, BPF_LD,
    BPF_RET, BPF_W,
};

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("SORBY's system call filter supports x86_64 and aarch64 only");

/// Newest system call reviewed for this filter. x86_64's x32 calls have bit
/// 30 set, so they land above it as well.
const NEWEST_REVIEWED: c_long = libc::SYS_mseal;

const DENIED: &[c_long] = &[
    // Changing mounts or namespaces: the box's own walls.
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_open_tree,
    libc::SYS_move_mount,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_mount_setattr,
    libc::SYS_unshare,
    libc::SYS_setns,
    // Reaching into other processes.
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_pidfd_getfd,
    libc::SYS_kcmp,
    // Kernel interfaces with a long history of privilege escalation bugs.
    // io_uring would also let the command sidestep this filter.
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    // Keyrings aren't namespaced, so they'd expose the host user's keys.
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_keyctl,
    // Opening files by handle ignores the box's view of the filesystem.
    libc::SYS_name_to_handle_at,
    libc::SYS_open_by_handle_at,
    libc::SYS_fanotify_init,
    // Running the machine itself.
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_kexec_load,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_kexec_file_load,
    libc::SYS_reboot,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_syslog,
    libc::SYS_acct,
    libc::SYS_quotactl,
    libc::SYS_quotactl_fd,
    libc::SYS_settimeofday,
    libc::SYS_clock_settime,
    libc::SYS_adjtimex,
    libc::SYS_clock_adjtime,
    libc::SYS_sethostname,
    libc::SYS_setdomainname,
    libc::SYS_vhangup,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_iopl,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_ioperm,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_modify_ldt,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_uselib,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_sysfs,
];

// linux/seccomp.h: SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV
const WAIT_KILLABLE_RECV: libc::c_ulong = 1 << 5;

const NAMESPACE_FLAGS: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET) as u32;

// The rest of the type argument is flags such as SOCK_CLOEXEC.
const SOCK_TYPE_MASK: u32 = 0xf;

// Offsets into the kernel's `struct seccomp_data`. Arguments are read as
// their low 32 bits: the ones checked here are ints, or have no meaning above.
const NR: u32 = 0;
const ARCH: u32 = 4;
const fn arg(n: u32) -> u32 {
    16 + 8 * n
}

const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
const NOTIFY: u32 = libc::SECCOMP_RET_USER_NOTIF;
const KILL: u32 = libc::SECCOMP_RET_KILL_PROCESS;
const fn errno(e: i32) -> u32 {
    libc::SECCOMP_RET_ERRNO | e as u32
}

fn load(offset: u32) -> sock_filter {
    sock_filter { code: (BPF_LD | BPF_W | BPF_ABS) as u16, jt: 0, jf: 0, k: offset }
}
fn ret(action: u32) -> sock_filter {
    sock_filter { code: (BPF_RET | BPF_K) as u16, jt: 0, jf: 0, k: action }
}
/// If `test k` holds, return `action`; otherwise fall through.
fn ret_if(test: u32, k: u32, action: u32) -> [sock_filter; 2] {
    [sock_filter { code: (BPF_JMP | test | BPF_K) as u16, jt: 0, jf: 1, k }, ret(action)]
}
/// Unless the loaded value is `k`, return `action`.
fn ret_if_not(k: u32, action: u32) -> [sock_filter; 2] {
    [sock_filter { code: (BPF_JMP | BPF_JEQ | BPF_K) as u16, jt: 1, jf: 0, k }, ret(action)]
}

/// Rules for one system call's argument. `body` must end in a return.
fn for_call(program: &mut Vec<sock_filter>, nr: c_long, body: Vec<sock_filter>) {
    program.push(sock_filter {
        code: (BPF_JMP | BPF_JEQ | BPF_K) as u16,
        jt: 0,
        jf: body.len() as u8,
        k: nr as u32,
    });
    program.extend(body);
}

fn build(walled: bool) -> Vec<sock_filter> {
    let eperm = errno(libc::EPERM);
    let enosys = errno(libc::ENOSYS);
    let mut p = vec![
        load(ARCH),
        sock_filter { code: (BPF_JMP | BPF_JEQ | BPF_K) as u16, jt: 1, jf: 0, k: AUDIT_ARCH },
        ret(KILL),
        load(NR),
    ];
    p.extend(ret_if(BPF_JGT, NEWEST_REVIEWED as u32, enosys));
    for &nr in DENIED {
        p.extend(ret_if(BPF_JEQ, nr as u32, eperm));
    }

    // clone3 passes its flags through memory, where a filter can't see them.
    // ENOSYS makes libc fall back to clone, whose flags are checked.
    p.extend(ret_if(BPF_JEQ, libc::SYS_clone3 as u32, enosys));
    let mut clone = vec![load(arg(0))];
    clone.extend(ret_if(BPF_JSET, NAMESPACE_FLAGS, eperm));
    clone.push(ret(ALLOW));
    for_call(&mut p, libc::SYS_clone, clone);

    // These type keystrokes into the terminal, which the host shell would run.
    let mut ioctl = vec![load(arg(1))];
    ioctl.extend(ret_if(BPF_JEQ, libc::TIOCSTI as u32, eperm));
    ioctl.extend(ret_if(BPF_JEQ, libc::TIOCLINUX as u32, eperm));
    ioctl.push(ret(ALLOW));
    for_call(&mut p, libc::SYS_ioctl, ioctl);

    // Only everyday sockets. Others (vsock, for one) bypass network namespaces
    // or are rarely used kernel code.
    let mut socket = vec![load(arg(0))];
    if !walled {
        socket.extend(ret_if(BPF_JEQ, libc::AF_UNIX as u32, ALLOW));
    }
    for family in [libc::AF_INET, libc::AF_INET6, libc::AF_NETLINK] {
        socket.extend(ret_if(BPF_JEQ, family as u32, ALLOW));
    }
    socket.push(ret(errno(libc::EAFNOSUPPORT)));
    for_call(&mut p, libc::SYS_socket, socket);

    // Many programs need socket pairs to talk to their own children. Stream
    // pairs can't be pointed at anything else, but datagram pairs can.
    if walled {
        let mut pair = vec![
            load(arg(1)),
            sock_filter { code: (BPF_ALU | BPF_AND | BPF_K) as u16, jt: 0, jf: 0, k: SOCK_TYPE_MASK },
        ];
        for kind in [libc::SOCK_STREAM, libc::SOCK_SEQPACKET] {
            pair.extend(ret_if(BPF_JEQ, kind as u32, ALLOW));
        }
        pair.push(ret(eperm));
        for_call(&mut p, libc::SYS_socketpair, pair);

        // Pause everything that names a destination, for `watch` to look at.
        // A sendto without an address is an ordinary send.
        let mut sendto = vec![load(arg(4))];
        sendto.extend(ret_if_not(0, NOTIFY));
        sendto.push(load(arg(4) + 4)); // the pointer's other half
        sendto.extend(ret_if_not(0, NOTIFY));
        sendto.push(ret(ALLOW));
        for_call(&mut p, libc::SYS_sendto, sendto);
        for nr in [libc::SYS_connect, libc::SYS_sendmsg, libc::SYS_sendmmsg] {
            p.extend(ret_if(BPF_JEQ, nr as u32, NOTIFY));
        }
    }

    // 0 sets the normal personality and 0xffffffff only asks for the current
    // one. The rest can turn off memory protections such as ASLR.
    let mut personality = vec![load(arg(0))];
    personality.extend(ret_if(BPF_JEQ, 0, ALLOW));
    personality.extend(ret_if(BPF_JEQ, u32::MAX, ALLOW));
    personality.push(ret(eperm));
    for_call(&mut p, libc::SYS_personality, personality);

    p.push(ret(ALLOW));
    p
}

/// Filter this process and everything it starts. Needs no_new_privs.
///
/// With `walled`, the box can't talk to a host service through a socket file,
/// even one in a shared folder, and attempts to connect anywhere pause until
/// someone answers them on the returned descriptor.
pub fn install(walled: bool) -> Result<Option<OwnedFd>> {
    let mut program = build(walled);
    let fprog = sock_fprog { len: program.len() as u16, filter: program.as_mut_ptr() };
    // Safety: `fprog` points at `program`, which outlives the call; the kernel copies it.
    let set = |flags: libc::c_ulong| unsafe {
        libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, flags, &fprog)
    };
    let mut rc;
    if walled {
        // A signal shouldn't cut a paused call short: some programs take that
        // to mean the connection has started. Linux before 5.19 can't help it.
        let listener = libc::SECCOMP_FILTER_FLAG_NEW_LISTENER;
        rc = set(listener | WAIT_KILLABLE_RECV);
        if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
            rc = set(listener);
        }
    } else {
        rc = set(0);
    }
    if rc < 0 {
        return Err(io::Error::last_os_error()).context("installing the system call filter");
    }
    // Safety: with that flag, the result is a new descriptor nothing else owns.
    Ok(walled.then(|| unsafe { OwnedFd::from_raw_fd(rc as RawFd) }))
}
