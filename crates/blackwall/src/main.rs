use std::path::PathBuf;

use anyhow::{Context, Result};
use blackwall::policy::{Destination, Policy};
use clap::{Parser, Subcommand};

/// A default-deny wall around AI agent sandboxes.
#[derive(Parser)]
#[command(name = "blackwall", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Check a policy, and show what each zone could reach in the worst case.
    Check { policy: PathBuf },
}

fn main() -> Result<()> {
    let Commands::Check { policy: path } = Cli::parse().command;
    let text = std::fs::read_to_string(&path).with_context(|| format!("reading {path:?}"))?;
    let policy = Policy::parse(&text)?;

    for zone in policy.zones() {
        let reach = policy.reach(zone).expect("zone comes from this policy");
        println!("{zone}");
        println!("  may reach:             {}", list(&reach.direct));
        println!("  if it hijacks those:   {}", list(&reach.if_hijacked));
    }
    for (destination, zones) in policy.meeting_points() {
        let zones: Vec<_> = zones.into_iter().collect();
        println!(
            "\nnote: {} can pass messages to each other through {destination}",
            zones.join(", ")
        );
    }
    Ok(())
}

fn list<'a>(destinations: impl IntoIterator<Item = &'a Destination>) -> String {
    let all: Vec<_> = destinations.into_iter().map(|d| d.to_string()).collect();
    if all.is_empty() {
        "nothing".into()
    } else {
        all.join(", ")
    }
}
