//! The way through the wall: a small HTTP CONNECT proxy, one per zone.
//!
//! A zone is known by which listener it arrived on. Nothing the box says can
//! change that.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{ensure, Result};

use crate::dial::Dial;
use crate::log::{Event, Log, Verdict};
use crate::policy::{Destination, Policy};

const MAX_HEAD_BYTES: usize = 8 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 64;

pub struct Gate {
    zone: String,
    policy: Arc<Policy>,
    log: Log,
    dialer: Box<dyn Dial>,
    open: AtomicUsize,
    blocked: AtomicUsize,
}

impl Gate {
    pub fn new(zone: &str, policy: Arc<Policy>, log: Log, dialer: Box<dyn Dial>) -> Result<Self> {
        ensure!(
            policy.zones().any(|z| z == zone),
            "zone {zone:?} isn't in the policy"
        );
        Ok(Gate {
            zone: zone.to_string(),
            policy,
            log,
            dialer,
            open: AtomicUsize::new(0),
            blocked: AtomicUsize::new(0),
        })
    }

    /// How many attempts to get out were blocked.
    pub fn blocked(&self) -> usize {
        self.blocked.load(Ordering::SeqCst)
    }

    /// Record an attempt to get out that never came to this gate. The caller
    /// has to be sure that it can't have worked.
    pub fn report_bypass(&self, target: &str, reason: &str) {
        self.deny(target, reason);
    }

    /// Serve one zone, forever. `listener` should be bound to loopback inside
    /// the box's own network namespace and handed out before the agent starts.
    /// A socket stays in the namespace it was made in, so only that box can
    /// connect to it, while this code runs outside.
    pub fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            let client = match listener.accept() {
                Ok((client, _)) => client,
                Err(_) => {
                    // Such as running out of file descriptors. Don't spin.
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }
            };
            let slot = Slot::take(&self);
            if slot.0.open.load(Ordering::SeqCst) > MAX_CONNECTIONS {
                self.refuse(&client, "", "too many connections at once");
                continue;
            }
            // If no thread can be started, the connection is simply dropped.
            let _ = thread::Builder::new().spawn(move || slot.0.handle(client));
        }
    }

    fn handle(&self, client: TcpStream) {
        let (method, target, early) = match read_request(&client) {
            Ok(request) => request,
            Err(e) => return self.refuse(&client, "", &e.to_string()),
        };
        if method != "CONNECT" {
            return self.refuse(&client, &target, "only CONNECT requests are supported");
        }
        let destination = match Destination::from_request(&target) {
            Ok(destination) => destination,
            Err(e) => return self.refuse(&client, &target, &e.to_string()),
        };
        if !self.policy.allows(&self.zone, &destination) {
            return self.refuse(&client, &target, "not on this zone's allow list");
        }
        // No record, no connection.
        if self.record(Verdict::Allowed, &target, None, None).is_err() {
            return respond(&client, "503 Service Unavailable");
        }
        match self.dialer.dial(&destination) {
            Ok(upstream) => {
                let (sent, received) = tunnel(&client, &upstream, &early);
                let _ = self.record(Verdict::Closed, &target, None, Some((sent, received)));
            }
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                self.refuse(&client, &target, &e.to_string())
            }
            Err(e) => {
                let _ = self.record(Verdict::Failed, &target, Some(e.to_string()), None);
                respond(&client, "502 Bad Gateway");
            }
        }
    }

    fn deny(&self, target: &str, reason: &str) {
        self.blocked.fetch_add(1, Ordering::SeqCst);
        let _ = self.record(Verdict::Denied, target, Some(reason.to_string()), None);
    }

    /// The box learns only that it was blocked. The reason goes in the log.
    fn refuse(&self, client: &TcpStream, target: &str, reason: &str) {
        self.deny(target, reason);
        respond(client, "403 Blocked by the Blackwall");
    }

    fn record(
        &self,
        verdict: Verdict,
        target: &str,
        reason: Option<String>,
        bytes: Option<(u64, u64)>,
    ) -> io::Result<()> {
        self.log.write(&Event {
            zone: &self.zone,
            verdict,
            target,
            reason,
            sent: bytes.map(|b| b.0),
            received: bytes.map(|b| b.1),
        })
    }
}

/// Counts one open connection for as long as it exists, even through a panic.
struct Slot(Arc<Gate>);

impl Slot {
    fn take(gate: &Arc<Gate>) -> Self {
        gate.open.fetch_add(1, Ordering::SeqCst);
        Slot(gate.clone())
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::SeqCst);
    }
}

fn respond(mut client: &TcpStream, status: &str) {
    let _ = client.set_write_timeout(Some(HEAD_TIMEOUT));
    let response = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = client.write_all(response.as_bytes());
}

/// Reads `<method> <target> HTTP/1.x` and its headers. Returns the method, the
/// target and any bytes sent after the headers. The headers are dropped.
fn read_request(mut client: &TcpStream) -> io::Result<(String, String, Vec<u8>)> {
    let bad = |why: &str| io::Error::new(ErrorKind::InvalidData, why.to_string());
    let deadline = Instant::now() + HEAD_TIMEOUT;
    let mut head = Vec::new();
    let mut chunk = [0; 1024];
    let end = loop {
        if let Some(i) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if head.len() > MAX_HEAD_BYTES {
            return Err(bad("the request headers are too long"));
        }
        // One deadline for the whole head, so a slow drip can't extend it.
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(bad("the request took too long"));
        }
        client.set_read_timeout(Some(left))?;
        match client.read(&mut chunk)? {
            0 => return Err(bad("the connection closed mid-request")),
            n => head.extend_from_slice(&chunk[..n]),
        }
    };
    client.set_read_timeout(None)?;

    let early = head.split_off(end + 4);
    let head = std::str::from_utf8(&head).map_err(|_| bad("the request isn't text"))?;
    let line = head.split("\r\n").next().unwrap_or_default();
    match line.split(' ').collect::<Vec<_>>()[..] {
        [method, target, "HTTP/1.1" | "HTTP/1.0"] => {
            Ok((method.to_string(), target.to_string(), early))
        }
        _ => Err(bad("not an HTTP request")),
    }
}

/// Copies both ways until both sides finish. Returns bytes sent and received,
/// from the box's point of view.
fn tunnel(client: &TcpStream, upstream: &TcpStream, early: &[u8]) -> (u64, u64) {
    let started = (|| {
        let mut to_client = client;
        to_client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        let mut to_upstream = upstream;
        to_upstream.write_all(early)
    })();
    if started.is_err() {
        return (0, 0);
    }
    thread::scope(|scope| {
        let received = scope.spawn(|| pump(upstream, client));
        let sent = pump(client, upstream);
        (early.len() as u64 + sent, received.join().unwrap_or(0))
    })
}

fn pump(mut from: &TcpStream, mut to: &TcpStream) -> u64 {
    let mut total = 0;
    let mut chunk = [0; 16 * 1024];
    loop {
        match from.read(&mut chunk) {
            Ok(0) => {
                let _ = to.shutdown(Shutdown::Write);
                return total;
            }
            Ok(n) if to.write_all(&chunk[..n]).is_ok() => total += n as u64,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            // Either side broke, so end the other direction too.
            _ => {
                let _ = from.shutdown(Shutdown::Both);
                let _ = to.shutdown(Shutdown::Both);
                return total;
            }
        }
    }
}
