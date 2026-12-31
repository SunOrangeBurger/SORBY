//! Answers name lookups made inside a box, always with "no such name".
//!
//! Tools that use the wall leave lookups to it. A lookup in the box therefore
//! comes from something trying to connect on its own, and logging it shows
//! which name it was after.

use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::gate::Gate;

/// Resolvers ask for IPv4 and IPv6 addresses separately, and repeat
/// themselves. Within this time, the same name counts once.
const SAME_LOOKUP: Duration = Duration::from_secs(1);

const HEADER: usize = 12;

/// Serve one zone, forever. Like the gate's listener, `socket` should be bound
/// to loopback inside the box's own network namespace.
pub fn serve(socket: UdpSocket, gate: Arc<Gate>) {
    let mut last: Option<(String, Instant)> = None;
    let mut packet = [0; 512];
    loop {
        let Ok((len, from)) = socket.recv_from(&mut packet) else {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        let Some((name, end)) = question(&packet[..len]) else {
            continue;
        };
        let repeat = last
            .as_ref()
            .is_some_and(|(seen, at)| *seen == name && at.elapsed() < SAME_LOOKUP);
        if !repeat {
            gate.report_bypass(&name, "looked up a name without going through the wall");
            last = Some((name, Instant::now()));
        }
        let _ = socket.send_to(&no_such_name(&packet[..end]), from);
    }
}

/// The name in a query's first question, and where that question ends.
fn question(packet: &[u8]) -> Option<(String, usize)> {
    let is_query = packet.get(2)? & 0x80 == 0;
    if !is_query || packet.get(4..6)? == [0, 0] {
        return None;
    }
    let mut labels = Vec::new();
    let mut at = HEADER;
    loop {
        let len = *packet.get(at)? as usize;
        at += 1;
        if len == 0 {
            break;
        }
        // Longer means a compression pointer, which a first question can't use.
        if len > 63 {
            return None;
        }
        labels.push(String::from_utf8_lossy(packet.get(at..at + len)?).into_owned());
        at += len;
    }
    let end = at + 4; // type and class
    packet.get(..end)?;
    Some((labels.join("."), end))
}

/// Turn a query, cut off after its first question, into its answer.
fn no_such_name(query: &[u8]) -> Vec<u8> {
    let mut answer = query.to_vec();
    answer[2] = 0x80 | (query[2] & 0x01); // a response, keeping "recursion desired"
    answer[3] = 0x80 | 3; // recursion available, NXDOMAIN
    answer[4..HEADER].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    answer
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUERY: &[u8] = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01";

    #[test]
    fn reads_the_name_and_refuses_it() {
        let (name, end) = question(QUERY).unwrap();
        assert_eq!((name.as_str(), end), ("example.com", QUERY.len()));
        let answer = no_such_name(QUERY);
        assert_eq!(answer[..12], *b"\x12\x34\x81\x83\0\x01\0\0\0\0\0\0");
        assert_eq!(answer[12..], QUERY[12..]);
        assert!(question(&answer).is_none(), "answered an answer");
    }

    #[test]
    fn broken_packets_are_ignored() {
        for len in 0..QUERY.len() {
            assert!(question(&QUERY[..len]).is_none(), "{len}");
        }
        assert!(question(b"\0\0\x01\0\0\x01\0\0\0\0\0\0\xc0\x0c\0\x01\0\x01").is_none());
    }
}
