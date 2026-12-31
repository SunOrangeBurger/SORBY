# SORBY

**S**ORBY **O**perates **R**ust **B**inary **Y**ards — named in proper linux tradition.

SORBY is a dependency-minimal safe mode for Linux programs, written from
scratch in Rust (that's the selling point). It runs a program sealed off from
the rest of your machine by talking to the kernel directly, instead of wrapping
an existing daemon like Docker or a helper like bubblewrap.

```
sorby run -- ./sketchy-app
```

That's the whole setup: no sudo, no image to download, no config. The program
gets your system's programs and libraries read-only, an empty home that
vanishes afterwards, and nothing else.

## What's locked by default

| | In the box | To open it up |
| --- | --- | --- |
| Your files | hidden | `--ro PATH` or `--rw PATH` |
| Network | off | `--wall POLICY` for chosen hosts, or `--net host` for everything |
| Environment variables | hidden, so API keys don't leak | `--env NAME` or `--env NAME=VALUE` |
| Memory | 1 GiB, then the kernel kills it | `--memory 4G` |
| Processes and threads | 64 | `--max-pids 500` |
| Throwaway disk space | 256 MiB | `--disk 1G` |
| CPU | not limited | `--cpu 0.2` limits it to 20% of one core |
| Root, capabilities, risky system calls | gone | can't be opened |

If a limit can't be set, the program doesn't start. `--no-limits` runs it
without the memory, CPU and process limits.

## Requirements

- Linux 5.12 or newer on x86_64 or aarch64, with user namespaces and cgroups v2.
- A systemd login session, which is how SORBY sets limits without root.
- Rust to build it (`rustup` — stable toolchain is fine).

On Ubuntu 23.10 and later, AppArmor stops ordinary programs from creating
namespaces, so use `sudo sorby run ...` there. The program in the box still
runs as you, never as real root.

## Build and run

```bash
cargo build --release
./target/release/sorby run -- /bin/bash
```

Some things to try inside:

```
$ ps aux                      # only the box's own processes
$ ls ~                        # empty
$ touch /usr/x                # Read-only file system
$ bomb(){ bomb|bomb& }; bomb  # stops at 64 processes
```

Give it a project to work on, with a tight leash:

```bash
sorby run --rw ~/code/project --memory 500M --cpu 0.5 -- make -C ~/code/project
```

### Putting an AI agent behind the Blackwall

`--wall` gives the box a network that reaches only the hosts you list. Write a
policy, here `wall.toml`:

```toml
[zone.agent]
allow = ["index.crates.io:443", "static.crates.io:443"]
```

```bash
sorby run --wall wall.toml --rw ~/code/project -- ./my-agent
```

Everything else is blocked. Every attempt to connect outside the box is logged to
`~/.local/state/sorby/wall`, and SORBY prints how many were blocked at the end.

- It works with tools that use the `HTTPS_PROXY` setting, such as curl, git over
  HTTPS, cargo and pip. Anything else, such as SSH, has no network.
- Only HTTPS-style connections pass. Plain HTTP is refused.
- A program that ignores the setting and connects directly fails, and the log
  shows the address or name it was after.
- Under `sudo` the log may land in root's home. SORBY prints its path at the end.
- The log stops at 64 MiB for each run. After that, the wall blocks everything.
- The box can't open Unix sockets, even in folders you share.
- **An allowed host can still be misused.** If it accepts uploads, the agent can
  upload to it.

To see how it holds up, [dare an open model to break out](breakout/README.md).
[The design](crates/blackwall/DESIGN.md) has the threat model and what isn't
built yet.

### Using a root filesystem

To use another distribution's programs instead of your own, point `--rootfs` at
one. You are uid 0 inside, and changes are thrown away unless you add `--persist`.

```bash
mkdir alpine-rootfs
curl -o alpine.tar.gz https://dl-cdn.alpinelinux.org/alpine/v3.19/releases/x86_64/alpine-minirootfs-3.19.1-x86_64.tar.gz
tar -xzf alpine.tar.gz -C alpine-rootfs    # without sudo, so that the files are yours

sorby run --rootfs ./alpine-rootfs -- /bin/sh
```

## How it works

Three processes stand between your shell and the program (`src/container.rs`):

1. The **supervisor** stays outside. It creates the cgroup, sets the limits,
   and only then lets the box start.
2. The **builder** enters new user, PID, mount, network, UTS, IPC and cgroup
   namespaces.
3. **Init** is PID 1 in the box. It assembles a new root from read-only pieces
   of the host, switches to it with `pivot_root`, drops every capability,
   installs a seccomp filter, and starts the program.

Each one dies with its parent, so killing SORBY always ends the box.

## Security posture — read this before trusting it with anything untrusted

SORBY makes it hard for a program to read your files, use your network, exhaust
your machine or attack other processes. It hasn't been audited, and it has
limits:

- **The box shares your kernel.** A kernel exploit can escape it. For code you
  believe is actively hostile, use a virtual machine or a disposable computer.
- **`--net host` is all or nothing.** It includes services on localhost and
  abstract Unix sockets, some of which (such as X11's) can control your desktop.
- **Don't share folders that contain sockets,** such as `/run` or `~/.ssh` agent
  folders. Even `--ro` lets the program talk to whatever is listening.
- **`--rw` folders have no size limit.** `--disk` only caps throwaway space.
- **The seccomp filter is a denylist** plus a refusal of system calls newer than
  the ones it was written for.

Some programs won't work: desktop apps (no display is shared), debuggers,
32-bit programs, and browsers, which build sandboxes of their own.

## Repository layout

```
src/
├── main.rs         # Command line
├── container.rs    # The three processes, signals, terminal, environment
├── namespaces.rs   # Namespaces and user mapping
├── filesystem.rs   # What the box can see
├── privileges.rs   # Capabilities, no_new_privs, parent-death signal
├── seccomp.rs      # System call filter
├── cgroups.rs      # Memory, CPU and process limits
├── wall.rs         # Connects a box to the Blackwall
└── watch.rs        # Reports connections that try to skip it
tests/
└── integration.rs  # Programs trying to get at things they shouldn't
crates/
└── blackwall/      # The wall around AI agents: policy, gate and log
breakout/           # Dares an AI model to get out of a walled box
```

Run the tests, including the ones for limits, with:

```bash
cargo test -- --include-ignored
```

The Blackwall has its own tests: `cargo test -p blackwall`.

## Extending it further

- Report what the program tried to do and was refused.
- A Blackwall around a whole group of boxes and the services they share.
- Landlock as a second layer under the mount namespace.
- A Wayland option for desktop apps.
- Pull images from a Docker-compatible registry.

## Where on earth are we know?

Currently we are waiting for some inspiration and need to strike us, and we will continue on our journey towards perfect containerization against malicious code, binaries, and basically creating a safe mode for any and all applications on linux, with the ability to control CPU, disk and network access, and so much more.