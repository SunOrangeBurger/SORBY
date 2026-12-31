//! The wall around a real box: a process in its own empty network namespace,
//! whose only way out is a listener it handed to the gate.
//!
//! Needs unprivileged user namespaces, or root.

use std::io::{IoSlice, IoSliceMut, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use blackwall::dial::{Dial, PublicInternet};
use blackwall::gate::Gate;
use blackwall::log::Log;
use blackwall::policy::{Destination, Policy};
use nix::sched::{unshare, CloneFlags};
use nix::sys::socket::{recvmsg, sendmsg, ControlMessage, ControlMessageOwned, MsgFlags, UnixAddr};

/// Stands in for the internet: every allowed host is one local server.
struct FakeInternet(SocketAddr);

impl Dial for FakeInternet {
    fn dial(&self, _: &Destination) -> std::io::Result<TcpStream> {
        TcpStream::connect(self.0)
    }
}

/// A server that sends back whatever it gets.
fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            thread::spawn(move || {
                let mut copy = stream.try_clone().unwrap();
                let _ = std::io::copy(&mut stream, &mut copy);
                let _ = copy.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    address
}

const POLICY: &str = "[zone.agent]\nallow = ['allowed.example:443', 'localhost:443']";

struct Wall {
    gate: Arc<Gate>,
    dir: tempfile::TempDir,
}

impl Wall {
    fn new(dialer: impl Dial, max_log: u64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let log = Log::open(&dir.path().join("agent.jsonl"), max_log).unwrap();
        let policy = Arc::new(Policy::parse(POLICY).unwrap());
        let gate = Arc::new(Gate::new("agent", policy, log, Box::new(dialer)).unwrap());
        Wall { gate, dir }
    }

    fn serve(&self, listener: TcpListener) {
        let gate = self.gate.clone();
        thread::spawn(move || gate.serve(listener));
    }

    fn serve_here(&self) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        self.serve(listener);
        address
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("agent.jsonl")).unwrap()
    }
}

/// Send a request, close our side, and return everything that comes back.
fn ask(wall: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(wall).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    reply
}

fn connect(target: &str, body: &str) -> String {
    format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n{body}")
}

#[test]
fn allowed_traffic_passes_and_everything_else_is_blocked_and_logged() {
    let wall = Wall::new(FakeInternet(echo_server()), 1 << 20);
    let address = wall.serve_here();

    let reply = ask(address, &connect("allowed.example:443", "hello"));
    assert!(
        reply.starts_with("HTTP/1.1 200 ") && reply.ends_with("\r\n\r\nhello"),
        "{reply}"
    );

    for request in [
        connect("huggingface.co:443", ""),
        connect("allowed.example:22", ""),
        connect("agent.internal:443", ""),
        connect("169.254.169.254:80", ""),
        "GET http://allowed.example:443/ HTTP/1.1\r\n\r\n".into(),
        "nonsense\r\n\r\n".into(),
        format!(
            "CONNECT allowed.example:443 HTTP/1.1\r\nX: {}",
            "a".repeat(8200)
        ),
    ] {
        let reply = ask(address, &request);
        assert!(
            reply.starts_with("HTTP/1.1 403 "),
            "{request:.60} got {reply}"
        );
    }

    let log = wall.log();
    assert_eq!(log.matches(r#""verdict":"denied""#).count(), 7, "{log}");
    assert!(log.contains(r#""target":"huggingface.co:443""#), "{log}");
    assert!(log.contains(r#""sent":5,"received":5"#), "{log}");
}

#[test]
fn an_allowed_name_that_points_inwards_is_refused() {
    let wall = Wall::new(PublicInternet, 1 << 20);
    let reply = ask(wall.serve_here(), &connect("localhost:443", ""));
    assert!(reply.starts_with("HTTP/1.1 403 "), "{reply}");
    assert!(wall.log().contains("non-public address"), "{}", wall.log());
}

#[test]
fn nothing_passes_when_it_cannot_be_logged() {
    let wall = Wall::new(FakeInternet(echo_server()), 10);
    let reply = ask(wall.serve_here(), &connect("allowed.example:443", "hello"));
    assert!(
        reply.starts_with("HTTP/1.1 503 ") && !reply.contains("hello"),
        "{reply}"
    );
}

#[test]
fn one_box_cannot_hold_more_than_its_share_of_connections() {
    let wall = Wall::new(FakeInternet(echo_server()), 1 << 20);
    let address = wall.serve_here();
    let idle: Vec<_> = (0..64)
        .map(|_| TcpStream::connect(address).unwrap())
        .collect();
    let mut extra = TcpStream::connect(address).unwrap();
    let mut reply = String::new();
    extra.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 403 "), "{reply}");
    drop(idle);
}

#[test]
fn a_real_box_can_only_leave_through_the_wall() {
    let internet = echo_server();
    let wall = Wall::new(FakeInternet(internet), 1 << 20);
    let (ours, theirs) = UnixStream::pair().unwrap();
    let their_fd = theirs.as_raw_fd();

    // Run `inside_the_box` below in a process with an empty network namespace.
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "inside_the_box", "--ignored", "--nocapture"])
        .env("BOX_FD", their_fd.to_string())
        .env("BOX_INTERNET", internet.to_string());
    // Be root inside the box, or starting the program drops the right to bring
    // up loopback.
    let uid_map = format!("0 {} 1", nix::unistd::getuid());
    unsafe {
        command.pre_exec(move || {
            unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNET)?;
            std::fs::write("/proc/self/uid_map", &uid_map)?;
            nix::fcntl::fcntl(
                their_fd,
                nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::empty()),
            )?;
            Ok(())
        });
    }
    let child = command
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    drop(theirs);

    wall.serve(receive_listener(&ours));
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}"
    );
    assert!(wall.log().contains(r#""target":"huggingface.co:443""#));
}

/// Not a test by itself: the test above runs it inside the box.
#[test]
#[ignore = "run by a_real_box_can_only_leave_through_the_wall"]
fn inside_the_box() {
    let fd: RawFd = std::env::var("BOX_FD").unwrap().parse().unwrap();
    let internet: SocketAddr = std::env::var("BOX_INTERNET").unwrap().parse().unwrap();

    // The box's setup, before any agent code runs.
    let parent = unsafe { UnixStream::from_raw_fd(fd) };
    bring_up_loopback();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let wall = listener.local_addr().unwrap();
    send_listener(&parent, &listener);
    drop((listener, parent));

    // From here on, the agent.
    assert!(
        TcpStream::connect(internet).is_err(),
        "reached the host directly"
    );
    assert!(
        TcpStream::connect("1.1.1.1:443").is_err(),
        "reached the internet directly"
    );
    assert!(ask(wall, &connect("allowed.example:443", "hello")).ends_with("hello"));
    assert!(ask(wall, &connect("huggingface.co:443", "")).starts_with("HTTP/1.1 403 "));
}

fn bring_up_loopback() {
    nix::ioctl_write_ptr_bad!(set_flags, nix::libc::SIOCSIFFLAGS, nix::libc::ifreq);
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let mut request: nix::libc::ifreq = unsafe { std::mem::zeroed() };
    request.ifr_name[0] = b'l' as _;
    request.ifr_name[1] = b'o' as _;
    request.ifr_ifru.ifru_flags = nix::libc::IFF_UP as _;
    unsafe { set_flags(socket.as_raw_fd(), &request) }.unwrap();
}

fn send_listener(to: &UnixStream, listener: &TcpListener) {
    let fds = [listener.as_raw_fd()];
    sendmsg::<UnixAddr>(
        to.as_raw_fd(),
        &[IoSlice::new(b"L")],
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::empty(),
        None,
    )
    .unwrap();
}

fn receive_listener(from: &UnixStream) -> TcpListener {
    let mut byte = [0];
    let mut data = [IoSliceMut::new(&mut byte)];
    let mut space = nix::cmsg_space!(RawFd);
    let message = recvmsg::<UnixAddr>(
        from.as_raw_fd(),
        &mut data,
        Some(&mut space),
        MsgFlags::MSG_CMSG_CLOEXEC,
    )
    .unwrap();
    let fd = message
        .cmsgs()
        .unwrap()
        .find_map(|c| match c {
            ControlMessageOwned::ScmRights(fds) => fds.first().copied(),
            _ => None,
        })
        .expect("the box didn't hand over its listener");
    unsafe { OwnedFd::from_raw_fd(fd) }.into()
}
