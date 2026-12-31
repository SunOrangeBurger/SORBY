mod cgroups;
mod container;
mod filesystem;
mod namespaces;
mod privileges;
mod seccomp;
mod wall;
mod watch;

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

/// SORBY: run a Linux program in safe mode, sealed off from the rest of the machine.
#[derive(Parser)]
#[command(name = "sorby", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a command inside a sealed box.
    ///
    /// By default it gets the host's programs and libraries read-only, an
    /// empty throwaway home, no network, and a clean environment.
    Run(RunArgs),
}

#[derive(clap::Args)]
pub struct RunArgs {
    /// Use this root filesystem (e.g. an extracted Alpine tarball) instead of
    /// the host's programs. Changes are thrown away unless --persist is given.
    #[arg(long)]
    pub rootfs: Option<PathBuf>,

    /// Write changes through to --rootfs instead of throwing them away.
    #[arg(long, requires = "rootfs")]
    pub persist: bool,

    /// Let the command read this host file or folder. Repeatable.
    #[arg(long, value_name = "PATH")]
    pub ro: Vec<PathBuf>,

    /// Let the command read AND change this host file or folder. Repeatable.
    #[arg(long, value_name = "PATH")]
    pub rw: Vec<PathBuf>,

    /// Network access. `host` shares the host's whole network, including
    /// services listening on localhost.
    #[arg(long, value_enum, default_value_t = Net::None)]
    pub net: Net,

    /// Put the command behind the Blackwall: no network except the hosts this
    /// policy file allows, with every request logged. Made for AI agents.
    #[arg(long, value_name = "POLICY")]
    pub wall: Option<PathBuf>,

    /// Which zone of the --wall policy the command is in. Only needed if the
    /// policy has more than one.
    #[arg(long, requires = "wall")]
    pub zone: Option<String>,

    /// Pass an environment variable: NAME copies yours, NAME=VALUE sets it. Repeatable.
    #[arg(long, value_name = "NAME[=VALUE]")]
    pub env: Vec<String>,

    /// Memory ceiling, e.g. "50M", "1G".
    #[arg(long, default_value = "1G", value_parser = cgroups::parse_size_to_bytes)]
    pub memory: u64,

    /// Fraction of a single CPU core, e.g. 0.2 for 20%. Omit for no CPU limit.
    #[arg(long, value_parser = parse_cpu)]
    pub cpu: Option<f64>,

    /// Most processes and threads that may exist at once.
    #[arg(long, default_value_t = 64, value_parser = clap::value_parser!(u64).range(1..))]
    pub max_pids: u64,

    /// Most throwaway disk space the command may fill (it is held in memory,
    /// so it also counts towards --memory). Does not cap --rw folders.
    #[arg(long, default_value = "256M", value_parser = cgroups::parse_size_to_bytes)]
    pub disk: u64,

    /// Run without the memory, CPU and process limits, for systems where
    /// SORBY can't set them.
    #[arg(long, conflicts_with_all = ["memory", "cpu", "max_pids"])]
    pub no_limits: bool,

    /// Command to run inside the box, e.g. `-- /bin/sh`.
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Net {
    None,
    Host,
}

fn parse_cpu(s: &str) -> anyhow::Result<f64> {
    let cpu: f64 = s.parse()?;
    // The kernel refuses quotas under 1ms per 100ms period.
    anyhow::ensure!(cpu.is_finite() && cpu >= 0.01, "must be at least 0.01");
    Ok(cpu)
}

fn main() {
    // Respects RUST_LOG (e.g. `RUST_LOG=debug`), and otherwise shows errors
    // only. Logs go to stderr so they never mix with the command's output.
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let Commands::Run(args) = Cli::parse().command;
    match container::run(args) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("sorby: {e:#}");
            std::process::exit(container::EXIT_SORBY_FAILED);
        }
    }
}
