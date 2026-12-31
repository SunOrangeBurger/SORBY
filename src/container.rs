//! Process lifecycle. Three processes stand between the host and the command:
//!
//! - the supervisor (what the user started) stays outside, sets the limits,
//!   and waits;
//! - the builder enters the namespaces and waits for init;
//! - init is PID 1 in the box. It builds the filesystem, gives up every
//!   privilege, starts the command, and reaps orphans.
//!
//! Each one dies with its parent, and the kernel kills the whole box with init.

use std::convert::Infallible;
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use anyhow::{Context, Result};
use nix::errno::Errno;
use nix::sys::signal::{self, SigHandler, SigSet, Signal};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::{self, ForkResult, Pid};

use crate::cgroups::{Cgroup, Limits};
use crate::filesystem::{Root, Share, View};
use crate::namespaces::{self, Identity};
use crate::wall::{self, Wall};
use crate::{privileges, seccomp, Net, RunArgs};

pub const HOSTNAME: &str = "isolated-box";

// Same meanings as in Docker and `env`.
pub const EXIT_SORBY_FAILED: i32 = 125;
const EXIT_CANNOT_EXEC: i32 = 126;
const EXIT_NOT_FOUND: i32 = 127;

const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

struct Plan {
    identity: Identity,
    view: View,
    host_network: bool,
    env: Vec<(String, String)>,
    program: String,
    args: Vec<String>,
    /// The terminal, if SORBY is in its foreground.
    terminal: Option<OwnedFd>,
}

/// Run the command in a box and return the exit code to pass on.
pub fn run(args: RunArgs) -> Result<i32> {
    let limits = (!args.no_limits)
        .then_some(Limits { memory: args.memory, cpu: args.cpu, pids: args.max_pids });
    // First, because without root this restarts SORBY under systemd.
    let cgroup = limits.as_ref().map(Cgroup::create).transpose()?;
    let (wall_policy, zone) = (args.wall.clone(), args.zone.clone());
    let plan = Plan::new(args)?;
    let wall = wall_policy
        .map(|path| Wall::new(&path, zone.as_deref(), &plan.view.writable()))
        .transpose()?;

    // Collect signals with sigwait below instead of being killed by them, so
    // that the box always gets cleaned up.
    let mut signals = SigSet::empty();
    for signal in [Signal::SIGCHLD, Signal::SIGTERM, Signal::SIGHUP, Signal::SIGINT, Signal::SIGQUIT, Signal::SIGTTOU] {
        signals.add(signal);
    }
    signals.thread_block()?;

    // The builder must not go on until it is in its cgroup and has its user
    // map. If the supervisor fails before that, the pipe closes and it stops.
    let (ready_rx, ready_tx) = unistd::pipe()?;
    let (go_rx, go_tx) = unistd::pipe()?;
    let (from_box, to_supervisor) = wall.as_ref().map(|_| wall::handoff()).transpose()?.unzip();
    let supervisor = unistd::getpid();

    // Safety: SORBY is single-threaded, so the child may use anything.
    let builder = match unsafe { unistd::fork().context("starting the builder")? } {
        ForkResult::Child => {
            drop((ready_rx, go_tx, from_box, wall));
            // The child must not run the supervisor's cleanup.
            std::mem::forget(cgroup);
            exit_with(build(&plan, supervisor, ready_tx, go_rx, to_supervisor))
        }
        ForkResult::Parent { child } => child,
    };
    drop((ready_tx, go_rx, to_supervisor));

    let started = (|| -> Result<bool> {
        let mut byte = [0];
        if File::from(ready_rx).read(&mut byte)? == 0 {
            return Ok(false); // The builder failed and has said why.
        }
        if let Some(cgroup) = &cgroup {
            cgroup.add(builder).context("putting the box under its limits")?;
        }
        plan.identity.write_maps(builder)?;
        File::from(go_tx).write_all(&[1])?;
        if let (Some(wall), Some(from_box)) = (&wall, from_box) {
            // The last fork in this process is behind it, so threads are fine.
            if let Some(sockets) = wall::receive_sockets(from_box)? {
                wall.serve(sockets)?;
            }
        }
        Ok(true)
    })();
    if started.is_err() {
        let _ = signal::kill(builder, Signal::SIGKILL);
    }

    let code = supervise(builder, &signals)?;
    if let Some(terminal) = &plan.terminal {
        let _ = unistd::tcsetpgrp(terminal, unistd::getpgrp());
    }
    started?;

    if let (Some(cgroup), Some(limits)) = (&cgroup, &limits) {
        if cgroup.hit_memory_limit() {
            eprintln!("sorby: the box ran out of its {} MiB of memory (--memory)", limits.memory >> 20);
        }
        if cgroup.hit_pids_limit() {
            eprintln!("sorby: the box hit its limit of {} processes (--max-pids)", limits.pids);
        }
    }
    if let Some(wall) = &wall {
        wall.report();
    }
    Ok(code)
}

fn supervise(builder: Pid, signals: &SigSet) -> Result<i32> {
    loop {
        match signals.wait()? {
            Signal::SIGCHLD => match waitpid(builder, Some(WaitPidFlag::WNOHANG))? {
                WaitStatus::StillAlive => {}
                status => return Ok(exit_code_from(status)),
            },
            Signal::SIGTTOU => {}
            signal => {
                let _ = signal::kill(builder, Signal::SIGKILL);
                waitpid(builder, None)?;
                return Ok(128 + signal as i32);
            }
        }
    }
}

impl Plan {
    fn new(args: RunArgs) -> Result<Self> {
        let host_network = args.net == Net::Host;
        let walled = args.wall.is_some();
        anyhow::ensure!(!(walled && host_network), "--net host would go around the --wall; use one or the other");
        let root = match args.rootfs {
            None => Root::Host,
            Some(path) => {
                let path = std::fs::canonicalize(&path).with_context(|| format!("resolving --rootfs {path:?}"))?;
                anyhow::ensure!(path != Path::new("/"), "--rootfs / would undo the box; leave it out to use the host's programs");
                Root::Rootfs { path, persist: args.persist }
            }
        };
        let on_host_root = matches!(root, Root::Host);
        let identity = Identity::pick(!on_host_root);
        let home = if on_host_root { "/home/sorby" } else { "/root" };

        let mut shares = Vec::new();
        for path in &args.ro {
            shares.push(Share::new(path, false)?);
        }
        for path in &args.rw {
            shares.push(Share::new(path, true)?);
        }
        let mut view = View {
            root,
            shares,
            disk_bytes: args.disk,
            host_network,
            uid: identity.inside_uid,
            gid: identity.inside_gid,
            home,
            cwd: if on_host_root { std::env::current_dir().unwrap_or_else(|_| "/".into()) } else { "/".into() },
        };

        let mut program = args.command[0].clone();
        if on_host_root && program.contains('/') {
            // `sorby run -- ./app` should just work, so show the box that one file.
            let path = std::fs::canonicalize(&program).with_context(|| format!("finding {program:?}"))?;
            anyhow::ensure!(path.is_file(), "{program:?} is not a file");
            if !view.shows(&path) {
                view.shares.push(Share::new(&path, false)?);
            }
            program = path.into_os_string().into_string().ok().context("the program's path is not valid UTF-8")?;
        }

        let terminal = File::options().read(true).write(true).open("/dev/tty").ok().map(OwnedFd::from);
        let terminal = terminal.filter(|tty| unistd::tcgetpgrp(tty) == Ok(unistd::getpgrp()));

        Ok(Self {
            identity,
            view,
            host_network,
            env: environment(&args.env, home, walled)?,
            program,
            args: args.command,
            terminal,
        })
    }
}

/// The host's environment often holds secrets such as API keys, so the box
/// gets only a few harmless variables and what was asked for.
fn environment(requested: &[String], home: &str, walled: bool) -> Result<Vec<(String, String)>> {
    let mut env = vec![("PATH".into(), PATH.into()), ("HOME".into(), home.into())];
    for name in ["TERM", "COLORTERM", "LANG", "LC_ALL", "TZ"] {
        if let Ok(value) = std::env::var(name) {
            env.push((name.into(), value));
        }
    }
    if walled {
        env.extend(wall::environment());
    }
    for item in requested {
        let (name, value) = match item.split_once('=') {
            Some((name, value)) => (name, value.to_string()),
            None => (item.as_str(), std::env::var(item).with_context(|| format!("--env {item}"))?),
        };
        anyhow::ensure!(!name.is_empty() && !item.contains('\0'), "--env {item:?} is not NAME or NAME=VALUE");
        env.push((name.into(), value));
    }
    Ok(env)
}

/// The builder.
fn build(plan: &Plan, supervisor: Pid, ready: OwnedFd, go: OwnedFd, to_supervisor: Option<OwnedFd>) -> Result<i32> {
    plan.identity.enter_user_namespace()?;
    File::from(ready).write_all(&[1])?;
    let mut byte = [0];
    if File::from(go).read(&mut byte)? == 0 {
        return Ok(EXIT_SORBY_FAILED); // The supervisor reports its own error.
    }
    plan.identity.assume()?;

    // Changing user resets this, so it can't be done any earlier.
    privileges::die_with_parent()?;
    anyhow::ensure!(unistd::getppid() == supervisor, "SORBY was stopped while starting");

    namespaces::enter_box_namespaces(!plan.host_network)?;
    if let Some(to_supervisor) = &to_supervisor {
        wall::hand_over_sockets(to_supervisor)?;
    }

    // Init can't see its parent's PID from inside the namespace, so it checks
    // on this pipe that the parent was still there when it asked to die with it.
    let (alive_rx, alive_tx) = unistd::pipe()?;
    // Safety: single-threaded, as above.
    match unsafe { unistd::fork().context("starting the box's init")? } {
        ForkResult::Child => {
            drop(alive_tx);
            exit_with(init(plan, alive_rx, to_supervisor))
        }
        ForkResult::Parent { child } => {
            drop((alive_rx, to_supervisor));
            let status = wait(child)?;
            drop(alive_tx);
            Ok(exit_code_from(status))
        }
    }
}

/// PID 1 in the box.
fn init(plan: &Plan, alive: OwnedFd, to_supervisor: Option<OwnedFd>) -> Result<i32> {
    privileges::die_with_parent()?;
    let mut poll = [nix::libc::pollfd { fd: std::os::fd::AsRawFd::as_raw_fd(&alive), events: 0, revents: 0 }];
    // Safety: one valid pollfd. It reports a hang-up once the builder is gone.
    if unsafe { libc::poll(poll.as_mut_ptr(), 1, 0) } != 0 {
        return Ok(EXIT_SORBY_FAILED);
    }
    drop(alive);

    unistd::sethostname(HOSTNAME).context("setting the box's hostname")?;
    plan.view.enter()?;

    privileges::drop_all()?;
    privileges::hide_from_box()?;
    match to_supervisor {
        Some(to_supervisor) => wall::install_filter(to_supervisor)?,
        None => drop(seccomp::install(false)?),
    }

    // Safety: single-threaded, as above.
    let command = match unsafe { unistd::fork().context("starting the command")? } {
        ForkResult::Child => {
            let error = exec(plan).unwrap_err();
            let code = match error.downcast_ref::<Errno>() {
                Some(Errno::ENOENT) => EXIT_NOT_FOUND,
                _ => EXIT_CANNOT_EXEC,
            };
            eprintln!("sorby: {error:#}");
            std::process::exit(code);
        }
        ForkResult::Parent { child } => child,
    };

    loop {
        match waitpid(None, Some(WaitPidFlag::WUNTRACED)) {
            Err(Errno::EINTR) => {}
            Err(e) => return Err(e).context("waiting for the command"),
            // The host's shell can't see the box's job stop, so Ctrl-Z would
            // only freeze the terminal. Undo it.
            Ok(WaitStatus::Stopped(pid, Signal::SIGTSTP)) if pid == command => {
                let _ = signal::killpg(command, Signal::SIGCONT);
            }
            Ok(status @ (WaitStatus::Exited(pid, _) | WaitStatus::Signaled(pid, _, _))) if pid == command => {
                return Ok(exit_code_from(status));
            }
            Ok(_) => {} // An orphan, now reaped.
        }
    }
}

fn exec(plan: &Plan) -> Result<Infallible> {
    // Without a process group of its own, `kill 0` in the box would also
    // signal the host processes that share SORBY's.
    unistd::setpgid(Pid::from_raw(0), Pid::from_raw(0)).context("creating a process group")?;
    if let Some(terminal) = &plan.terminal {
        // SIGTTOU is still blocked here, as this needs.
        unistd::tcsetpgrp(terminal.as_fd(), unistd::getpgrp()).context("handing over the terminal")?;
    }
    // Rust ignores SIGPIPE, and exec would pass that and the mask on.
    // Safety: restores a default handler.
    unsafe { signal::signal(Signal::SIGPIPE, SigHandler::SigDfl)? };
    SigSet::empty().thread_set_mask()?;

    // Leave nothing open but stdin, stdout and stderr.
    // Safety: only marks descriptors to be closed by exec.
    let rc = unsafe { libc::syscall(libc::SYS_close_range, 3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) };
    Errno::result(rc).context("closing open files (needs Linux 5.11)")?;

    for (name, _) in std::env::vars_os() {
        std::env::remove_var(name);
    }
    for (name, value) in &plan.env {
        std::env::set_var(name, value);
    }

    let program = CString::new(plan.program.as_str())?;
    let args = plan.args.iter().map(|a| CString::new(a.as_str())).collect::<Result<Vec<_>, _>>()?;
    unistd::execvp(&program, &args)
        .with_context(|| format!("can't run {:?} (is it visible inside the box?)", plan.args[0]))
}

/// End a forked child here; it must never return into the parent's code.
fn exit_with(result: Result<i32>) -> ! {
    std::process::exit(result.unwrap_or_else(|e| {
        eprintln!("sorby: {e:#}");
        EXIT_SORBY_FAILED
    }))
}

fn wait(pid: Pid) -> Result<WaitStatus> {
    loop {
        match waitpid(pid, None) {
            Err(Errno::EINTR) => {}
            status => return status.context("waiting for the box"),
        }
    }
}

fn exit_code_from(status: WaitStatus) -> i32 {
    match status {
        WaitStatus::Exited(_, code) => code,
        WaitStatus::Signaled(_, signal, _) => 128 + signal as i32,
        _ => EXIT_SORBY_FAILED,
    }
}
