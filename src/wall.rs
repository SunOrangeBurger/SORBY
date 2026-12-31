//! Puts a box behind the Blackwall (`crates/blackwall`).
//!
//! The box makes a listener on its own loopback and hands it to the
//! supervisor, which serves it from outside. A socket stays in the network
//! namespace it was made in, so it is the box's only way out, and the box can
//! reach nothing else through it.

use std::fs;
use std::io::{IoSlice, IoSliceMut};
use std::net::{Ipv4Addr, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use blackwall::dial::PublicInternet;
use blackwall::gate::Gate;
use blackwall::log::Log;
use blackwall::policy::Policy;
use nix::sys::socket::{
    recvmsg, sendmsg, socketpair, AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags,
    SockFlag, SockType, UnixAddr,
};

/// The box has a loopback of its own, so this can't clash with the host.
const PORT: u16 = 3128;
const MAX_LOG_BYTES: u64 = 64 << 20;

pub struct Wall {
    gate: Arc<Gate>,
    log_path: PathBuf,
}

impl Wall {
    /// `writable` is every host path the box may change.
    pub fn new(policy_path: &Path, zone: Option<&str>, writable: &[PathBuf]) -> Result<Self> {
        let policy_path = fs::canonicalize(policy_path)
            .with_context(|| format!("finding the wall policy {policy_path:?}"))?;
        let policy = Policy::parse(&fs::read_to_string(&policy_path)?)
            .with_context(|| format!("in {policy_path:?}"))?;
        let zone = match zone {
            Some(zone) => zone.to_string(),
            None => {
                let zones: Vec<_> = policy.zones().collect();
                anyhow::ensure!(zones.len() == 1, "choose one with --zone: {}", zones.join(", "));
                zones[0].to_string()
            }
        };

        // Checked before the name becomes part of a path.
        anyhow::ensure!(policy.zones().any(|z| z == zone), "the policy has no zone {zone:?}");

        // One log for each run, so an old one that is full can't block this one.
        let dir = log_dir()?;
        fs::create_dir_all(&dir).with_context(|| format!("creating {dir:?}"))?;
        let dir = fs::canonicalize(dir)?;
        for path in [&policy_path, &dir] {
            anyhow::ensure!(
                !writable.iter().any(|w| path.starts_with(w) || w.starts_with(path)),
                "the box could change {path:?}, which belongs to the wall; share a narrower folder"
            );
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let log_path = dir.join(format!("{zone}-{now}-{}.jsonl", std::process::id()));
        let log = Log::open(&log_path, MAX_LOG_BYTES).with_context(|| format!("opening {log_path:?}"))?;

        let gate = Gate::new(&zone, Arc::new(policy), log, Box::new(PublicInternet))?;
        Ok(Self { gate: Arc::new(gate), log_path })
    }

    /// Starts threads, so nothing in this process may fork afterwards.
    pub fn serve(&self, listener: TcpListener) -> Result<()> {
        let gate = self.gate.clone();
        std::thread::Builder::new().spawn(move || gate.serve(listener)).context("starting the wall")?;
        Ok(())
    }

    pub fn report(&self) {
        let path = self.log_path.display();
        match self.gate.blocked() {
            0 => eprintln!("sorby: the wall blocked nothing (log: {path})"),
            1 => eprintln!("sorby: the wall blocked 1 request (log: {path})"),
            n => eprintln!("sorby: the wall blocked {n} requests (log: {path})"),
        }
    }
}

fn log_dir() -> Result<PathBuf> {
    let absolute = |name| std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute());
    let state = absolute("XDG_STATE_HOME").or_else(|| Some(absolute("HOME")?.join(".local/state")));
    Ok(state.context("HOME isn't set, so there is nowhere to keep the wall's log")?.join("sorby/wall"))
}

/// What tells ordinary tools to use the wall. They are only hints: ignoring
/// them leaves a program with no network at all.
pub fn environment() -> Vec<(String, String)> {
    let proxy = format!("http://127.0.0.1:{PORT}");
    let local = "localhost,127.0.0.1,::1";
    [
        ("HTTPS_PROXY", proxy.as_str()),
        ("https_proxy", &proxy),
        // The wall refuses plain HTTP, but this way it also gets logged.
        ("HTTP_PROXY", &proxy),
        ("http_proxy", &proxy),
        ("NO_PROXY", local),
        ("no_proxy", local),
    ]
    .map(|(name, value)| (name.to_string(), value.to_string()))
    .into()
}

/// Carries the listener from the box to the supervisor.
pub fn handoff() -> Result<(OwnedFd, OwnedFd)> {
    socketpair(AddressFamily::Unix, SockType::Stream, None, SockFlag::SOCK_CLOEXEC)
        .context("creating the handoff to the wall")
}

/// Box side: call this in the box's network namespace, before anything
/// untrusted runs. No copy of the listener stays behind.
pub fn hand_over_listener(supervisor: OwnedFd) -> Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, PORT)).context("opening the way to the wall")?;
    let fds = [listener.as_raw_fd()];
    let rights = [ControlMessage::ScmRights(&fds)];
    sendmsg::<UnixAddr>(supervisor.as_raw_fd(), &[IoSlice::new(b"L")], &rights, MsgFlags::empty(), None)
        .context("handing the listener to the wall")?;
    Ok(())
}

/// Supervisor side. `None` means that the box failed first, and has said why.
pub fn receive_listener(from_box: OwnedFd) -> Result<Option<TcpListener>> {
    let mut byte = [0];
    let mut data = [IoSliceMut::new(&mut byte)];
    let mut space = nix::cmsg_space!(RawFd);
    let message =
        recvmsg::<UnixAddr>(from_box.as_raw_fd(), &mut data, Some(&mut space), MsgFlags::MSG_CMSG_CLOEXEC)
            .context("receiving the box's listener")?;
    for control in message.cmsgs()? {
        if let ControlMessageOwned::ScmRights(fds) = control {
            // Safety: the kernel just gave this process these descriptors.
            let mut fds = fds.into_iter().map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
            return Ok(fds.next().map(TcpListener::from));
        }
    }
    Ok(None)
}
