//! What each zone may reach. A zone is one walled box: an agent's sandbox, or
//! a shared service such as a package mirror.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;

/// Reserved for private use by ICANN, so it can never clash with a real host.
const ZONE_SUFFIX: &str = ".internal";

/// One place a connection can go.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Destination {
    /// An outside host, matched exactly.
    Host { host: String, port: u16 },
    /// Another zone behind this wall.
    Zone(String),
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Destination::Host { host, port } => write!(f, "{host}:{port}"),
            Destination::Zone(name) => write!(f, "zone:{name}"),
        }
    }
}

impl Destination {
    /// Parse what a sandbox asked for, e.g. `index.crates.io:443`, or
    /// `package-mirror.internal:443` for another zone.
    pub fn from_request(target: &str) -> Result<Self> {
        let (host, port) = split_host_port(target)?;
        match host.strip_suffix(ZONE_SUFFIX) {
            Some(zone) => {
                check_zone_name(zone)?;
                Ok(Destination::Zone(zone.to_string()))
            }
            None => Ok(Destination::Host { host, port }),
        }
    }

    /// Parse an `allow` entry: `host:port` or `zone:name`.
    fn from_policy(entry: &str) -> Result<Self> {
        if let Some(zone) = entry.strip_prefix("zone:") {
            check_zone_name(zone)?;
            return Ok(Destination::Zone(zone.to_string()));
        }
        let (host, port) = split_host_port(entry)?;
        ensure!(
            !host.ends_with(ZONE_SUFFIX),
            "{ZONE_SUFFIX} names are zones; write \"zone:<name>\" instead"
        );
        Ok(Destination::Host { host, port })
    }
}

/// Everything the wall enforces. Built only by [`Policy::parse`], so a value
/// of this type has already been validated.
#[derive(Debug, Clone)]
pub struct Policy {
    zones: BTreeMap<String, BTreeSet<Destination>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    zone: BTreeMap<String, ZoneFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ZoneFile {
    #[serde(default)]
    allow: Vec<String>,
}

/// What a zone can reach, on paper and in the worst case.
#[derive(Debug, PartialEq, Eq)]
pub struct Reach {
    /// What the policy lists.
    pub direct: BTreeSet<Destination>,
    /// What it gains by taking over every zone it can reach, and every zone
    /// those can reach, and so on. Excludes `direct`.
    pub if_hijacked: BTreeSet<Destination>,
}

impl Policy {
    pub fn parse(text: &str) -> Result<Self> {
        let file: PolicyFile = toml::from_str(text).context("reading the policy")?;
        ensure!(!file.zone.is_empty(), "the policy has no zones");

        let mut zones = BTreeMap::new();
        for (name, zone) in &file.zone {
            check_zone_name(name)?;
            let mut allow = BTreeSet::new();
            for entry in &zone.allow {
                let destination = Destination::from_policy(entry)
                    .with_context(|| format!("zone {name:?}, allow entry {entry:?}"))?;
                if let Destination::Zone(other) = &destination {
                    ensure!(other != name, "zone {name:?} lists itself");
                    ensure!(
                        file.zone.contains_key(other),
                        "zone {name:?} allows zone {other:?}, which isn't defined"
                    );
                }
                allow.insert(destination);
            }
            zones.insert(name.clone(), allow);
        }
        Ok(Policy { zones })
    }

    pub fn zones(&self) -> impl Iterator<Item = &str> {
        self.zones.keys().map(String::as_str)
    }

    /// Anything unlisted, including an unknown zone, is not allowed.
    pub fn allows(&self, zone: &str, destination: &Destination) -> bool {
        self.zones
            .get(zone)
            .is_some_and(|allow| allow.contains(destination))
    }

    pub fn reach(&self, zone: &str) -> Option<Reach> {
        let direct = self.zones.get(zone)?.clone();
        let mut all = BTreeSet::new();
        let mut queue: Vec<_> = direct.iter().cloned().collect();
        while let Some(destination) = queue.pop() {
            if !all.insert(destination.clone()) {
                continue;
            }
            if let Destination::Zone(name) = &destination {
                queue.extend(self.zones[name].iter().cloned());
            }
        }
        all.remove(&Destination::Zone(zone.to_string()));
        let if_hijacked = all.difference(&direct).cloned().collect();
        Some(Reach {
            direct,
            if_hijacked,
        })
    }

    /// Destinations that two or more zones can reach directly. Those zones can
    /// leave messages for each other there, even with no direct link.
    pub fn meeting_points(&self) -> BTreeMap<Destination, BTreeSet<&str>> {
        let mut points: BTreeMap<Destination, BTreeSet<&str>> = BTreeMap::new();
        for (zone, allow) in &self.zones {
            for destination in allow {
                points.entry(destination.clone()).or_default().insert(zone);
            }
        }
        points.retain(|_, zones| zones.len() > 1);
        points
    }
}

fn check_zone_name(name: &str) -> Result<()> {
    ensure!(
        is_label(name) && name.len() <= 32 && !name.contains(|c: char| c.is_ascii_uppercase()),
        "zone name {name:?} must be 1 to 32 lowercase letters, digits or hyphens"
    );
    Ok(())
}

/// Splits `host:port`, returning the host in one canonical spelling so that a
/// policy entry and a request can be compared as plain strings.
fn split_host_port(text: &str) -> Result<(String, u16)> {
    let (host, port) = text.rsplit_once(':').context("expected host:port")?;
    ensure!(
        !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()),
        "invalid port"
    );
    let port: u16 = port.parse().context("invalid port")?;
    ensure!(port != 0, "invalid port");

    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    ensure!(host.len() <= 253, "host name is too long");
    if !host.split('.').all(is_label) {
        bail!("not a plain host name (wildcards and IPv6 addresses aren't supported)");
    }
    // Resolvers read names like 127.1 or 0x7f000001 as IP addresses. No real
    // top-level domain starts with a digit.
    let last = host.rsplit('.').next().unwrap_or_default();
    ensure!(
        !last.starts_with(|c: char| c.is_ascii_digit()),
        "IP addresses aren't supported; use a host name"
    );
    Ok((host, port))
}

fn is_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(name: &str) -> Destination {
        Destination::from_request(name).unwrap()
    }

    fn zone(name: &str) -> Destination {
        Destination::Zone(name.into())
    }

    #[test]
    fn only_exact_matches_are_allowed() {
        let policy = Policy::parse("[zone.agent]\nallow = ['crates.io:443']").unwrap();
        for ok in ["crates.io:443", "CRATES.io:443", "crates.io.:443"] {
            assert!(policy.allows("agent", &host(ok)), "{ok}");
        }
        for no in [
            "crates.io:80",
            "x.crates.io:443",
            "crates.io.evil.com:443",
            "evilcrates.io:443",
        ] {
            assert!(!policy.allows("agent", &host(no)), "{no}");
        }
        assert!(!policy.allows("stranger", &host("crates.io:443")));
    }

    #[test]
    fn a_zone_with_no_list_reaches_nothing() {
        let policy = Policy::parse("[zone.agent]").unwrap();
        assert!(!policy.allows("agent", &host("crates.io:443")));
    }

    #[test]
    fn ambiguous_targets_are_refused() {
        for bad in [
            "",
            "crates.io",
            "crates.io:",
            "crates.io:0",
            "crates.io:+443",
            "crates.io:65536",
            "*.crates.io:443",
            "user@crates.io:443",
            "crates.io/x:443",
            "crates.io\0.evil.com:443",
            "cr\u{430}tes.io:443",
            "a..b:443",
            "[::1]:443",
            "127.0.0.1:443",
            "127.1:443",
            "2130706433:443",
            "0x7f000001:443",
        ] {
            assert!(Destination::from_request(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn mistakes_in_a_policy_are_errors() {
        for bad in [
            "",
            "[zone.agent]\nalow = []",
            "[zones.agent]",
            "[zone.Agent]",
            "[zone.agent]\nallow = ['*:443']",
            "[zone.agent]\nallow = ['zone:missing']",
            "[zone.agent]\nallow = ['zone:agent']",
            "[zone.agent]\nallow = ['mirror.internal:443']",
        ] {
            assert!(Policy::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn reach_follows_hijacked_zones() {
        // The July 2026 shape: the agent has no internet access on paper, but
        // the mirror does. The two mirrors point at each other, so this also
        // checks that a loop ends.
        let policy = Policy::parse(
            "[zone.agent]\nallow = ['zone:mirror']
             [zone.mirror]\nallow = ['zone:backup']
             [zone.backup]\nallow = ['zone:mirror', 'huggingface.co:443']",
        )
        .unwrap();
        let reach = policy.reach("agent").unwrap();
        assert_eq!(reach.direct, [zone("mirror")].into());
        assert_eq!(
            reach.if_hijacked,
            [zone("backup"), host("huggingface.co:443")].into()
        );
        assert!(policy.reach("stranger").is_none());
    }

    #[test]
    fn shared_destinations_are_meeting_points() {
        let policy = Policy::parse(
            "[zone.a]\nallow = ['zone:mirror', 'a.com:443']
             [zone.b]\nallow = ['zone:mirror']
             [zone.mirror]",
        )
        .unwrap();
        assert_eq!(
            policy.meeting_points(),
            [(zone("mirror"), ["a", "b"].into())].into()
        );
    }
}
