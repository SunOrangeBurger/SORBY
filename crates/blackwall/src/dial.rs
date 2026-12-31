//! Outbound connections, made from outside the box on a zone's behalf.

use std::io::{Error, ErrorKind, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::policy::Destination;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How the gate reaches a destination the policy has already allowed.
pub trait Dial: Send + Sync + 'static {
    fn dial(&self, destination: &Destination) -> Result<TcpStream>;
}

/// Connects to public internet addresses only. An allowed name that points at
/// this machine, the local network or a cloud metadata service is refused, so
/// whoever controls the name's DNS can't aim the wall inwards.
pub struct PublicInternet;

impl Dial for PublicInternet {
    fn dial(&self, destination: &Destination) -> Result<TcpStream> {
        let Destination::Host { host, port } = destination else {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "connecting one zone to another isn't built yet",
            ));
        };
        let addresses: Vec<_> = (host.as_str(), *port).to_socket_addrs()?.collect();
        // Connect to the addresses just checked, never to the name again: a
        // second lookup could give a different answer.
        connect_public(&addresses)
    }
}

fn connect_public(addresses: &[SocketAddr]) -> Result<TcpStream> {
    if let Some(bad) = addresses.iter().find(|a| !is_public(a.ip())) {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            format!("the name points at a non-public address, {}", bad.ip()),
        ));
    }
    let mut last = Error::new(ErrorKind::NotFound, "the name has no addresses");
    for address in addresses {
        match TcpStream::connect_timeout(address, CONNECT_TIMEOUT) {
            // Same address at both ends means it is one of this machine's own.
            Ok(stream) if stream.local_addr()?.ip() == address.ip() => {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    "the name points at this machine",
                ));
            }
            Ok(stream) => return Ok(stream),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// `IpAddr::is_global` isn't stable yet, so this follows the IANA
/// special-purpose registries and refuses whatever they mark as not global.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..128).contains(&b)) // carrier-grade NAT
        || (a == 169 && b == 254) // link-local, cloud metadata
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 88 && c == 99) // 6to4 relays
        || (a == 198 && (b == 18 || b == 19)) // benchmarking
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224) // multicast, reserved, broadcast
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // Only 2000::/3 is handed out as global unicast. That already leaves out
    // loopback, private, link-local, IPv4-mapped and NAT64 addresses.
    (s[0] & 0xe000) == 0x2000
        && !(s[0] == 0x2001 && s[1] < 0x200) // protocol assignments, Teredo
        && !(s[0] == 0x2001 && s[1] == 0xdb8) // documentation
        && s[0] != 0x2002 // 6to4, which wraps an IPv4 address
        && !(s[0] == 0x3fff && s[1] < 0x1000) // documentation
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_public_addresses_are_recognised() {
        for private in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
            "2001::1",
            "2001:db8::1",
            "2002:7f00:1::",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!is_public(private.parse().unwrap()), "{private}");
        }
        for public in [
            "1.1.1.1",
            "100.128.0.1",
            "172.32.0.1",
            "192.0.1.1",
            "2606:4700::1111",
            "2001:4860:4860::8888",
        ] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
    }

    #[test]
    fn one_private_address_refuses_the_whole_name() {
        let addresses = ["1.1.1.1:443", "127.0.0.1:443"].map(|a| a.parse().unwrap());
        let error = connect_public(&addresses).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    }
}
