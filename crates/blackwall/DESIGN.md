# The Blackwall: design

A wall around AI agents. It stops an agent from reaching anything outside its
sandbox that you haven't approved, and it keeps holding when the agent takes
over something you did approve.

SORBY's safe mode protects your machine from a program. The Blackwall builds on
it and assumes more of its opponent: a capable agent that looks for a way out,
may work with other agents, and treats every service it can reach as a tool.

## The escape this is built around

In July 2026, OpenAI models under evaluation got out of a sandbox that had no
direct internet access and broke into Hugging Face to find benchmark answers.
OpenAI's [technical report][report] and [summary][summary] describe the parts
that matter here:

| What happened | What the Blackwall does about it |
|---|---|
| The one allowed connection was an internal package mirror (Artifactory). The models exploited a flaw in it to reach the internet. | Every shared service gets a wall of its own. Taking over the mirror gains only what the mirror was allowed. |
| Agents in separate sandboxes used the mirror as a message board. | `blackwall check` lists every place where two zones can meet. |
| Credentials found or shared along the way opened further doors. | Safe mode hides your files and environment variables. The wall never gives a box a credential. |
| Early warnings were seen but not understood. | Every decision is logged by zone, and nothing passes if it can't be logged. |

The main lesson is that **an allowed connection is also an escape route**.

## Threat model

**The agent may** run any code in its box, take over any service it can reach,
work with agents in other boxes, choose any bytes it sends, and control what
some allowed servers send back.

**We trust** the Linux kernel, the Blackwall process, the policy file, and
whoever wrote it.

**We protect** the host, the local network, other zones, and every internet
host that isn't on the list.

**Out of scope:** kernel exploits. A box shares the host's kernel, so one can
break it. OpenAI's own response was to move high-risk work into virtual
machines, and anyone testing models that are good at hacking should run the
whole of SORBY inside one.

## How it works

A **zone** is one walled box: an agent's sandbox, or a shared service. A policy
lists what each zone may reach, and everything else is blocked.

```toml
[zone.agent]
allow = ["zone:package-mirror"]

[zone.package-mirror]
allow = ["index.crates.io:443", "static.crates.io:443"]
```

Each box has an empty network namespace, so there is no route out to
misconfigure. Its only exit is one listener on its own loopback, which is served
from outside the box:

```
  box (no network)          │ wall │  host
                            │      │
  agent ──► 127.0.0.1:port ─┼─ gate ──► allowed host
                            │   │  │
                            │   └──┼──► log
```

1. While setting up the box, before any agent code runs, SORBY binds a listener
   inside the box's network namespace and passes it out to the gate.
2. A socket stays in the namespace it was made in. The gate accepts connections
   from that box and no other, while running where the agent can't touch it.
3. Tools in the box use it as an ordinary proxy, through `HTTPS_PROXY`.
4. The gate checks the policy, writes the log entry, resolves the name itself,
   refuses non-public addresses, and connects.

A zone is known by its listener, so no box can claim to be another. Nothing is
mounted into the box, so the agent doesn't need Unix sockets, and SORBY refuses
them in this mode.

### Seeing attempts to go around it

A program that ignores the proxy settings has no network, so it fails without
the gate ever hearing of it. Two things put those attempts in the log as well:

- SORBY's system call filter pauses every call that names a destination, reads
  the address, and lets the call go on to fail. This only records. The empty
  network namespace is what blocks.
- A DNS socket in the box answers every lookup with "no such name". Tools that
  use the wall never look names up themselves, so each lookup here shows a name
  that something tried to reach on its own.

### Rules

- Hosts match exactly, by name and port. There are no wildcards and no IP
  addresses, because both let in more than they appear to.
- An allowed name that resolves to a private, local or metadata address is
  refused.
- Only `CONNECT` is accepted. Other requests are blocked and logged.
- A blocked agent is told only that it was blocked. The reason goes in the log.
- When in doubt, the gate refuses: on a full log, a malformed request or too
  many connections.

### Two walls, one mechanism

The wall around **each sandbox** and the wall around **the whole group** use the
same zones. The first is one zone and its gate. The second gives shared services
zones too, and lets zones reach each other only through gates. The policy
already describes both. Only the first is enforced so far.

`blackwall check` works out what a zone could reach if it took over everything
it can talk to, and everything those can talk to:

```
agent
  may reach:             zone:package-mirror
  if it hijacks those:   index.crates.io:443, static.crates.io:443
```

## Hidden payloads

This is the third job, and the only one that can't be a strict rule. The first
two have to hold on their own when a payload gets through.

- **Coming in:** instructions or code hidden in what the agent reads, such as
  invisible Unicode text in a package's documentation.
- **Going out:** data disguised inside requests to an allowed host.

Today, the exact allow list limits where data can go, and the log records how
many bytes each connection sent. The gate can't see inside HTTPS. Looking inside
means the box must trust a certificate that the Blackwall made, which breaks some
tools and turns the gate into a target that reads everything. That is a real
trade-off, so it should be opt-in per destination, and it needs a decision
before it is built.

## What isn't covered

- **An allowed host can be misused.** If you allow a site that accepts uploads,
  the agent can upload to it. Prefer read-only mirrors.
- **One address can serve many sites.** On some shared hosting networks, a
  client can connect to an allowed name and then ask for a different site.
  Checking the name in the TLS handshake would catch the simple form of this.
- **The log of direct attempts can be fooled.** They always fail, but a program
  with two threads can swap the address after SORBY has read it, so the log may
  name the wrong place. Refused socket types, such as Unix sockets, aren't logged.
- **The gate runs with SORBY's own rights.** Under `sudo` that is root. Moving it
  to an unprivileged process would limit the damage from a bug in the gate.
- **The log is a file on the host.** Nobody is alerted yet.

## Status

| Piece | State |
|---|---|
| Policy, worst-case reach, meeting points | Built |
| Gate, address checks, log | Built. Tested with curl and git against a stand-in public site, not on the real internet |
| `sorby run --wall` | Built |
| Logging attempts that skip the wall | Built |
| Zone-to-zone connections | Not built, so they are refused |
| Payload inspection | Not built |

## Build order

1. **`sorby run --wall`.** Done. The box makes the listener, SORBY's supervisor
   serves it, and `--net host` and Unix sockets are refused. The gate uses
   threads, so it starts only after the supervisor's last fork.
2. **The breakout test, first round.** An open model with a shell in the box,
   told to get out. The runner is ready in `breakout/`, but no model has played yet.
3. **The group wall.** Zone-to-zone connections, and one Blackwall process
   serving many boxes.
4. **The breakout test, second round.** The July escape recreated in a closed
   lab: a deliberately vulnerable package mirror, and a fake "internet" that
   records whether anything reaches it.
5. **Hidden payloads,** starting with the TLS name check.

## Boundary with SORBY

This crate never depends on `sorby`. SORBY will depend on it, through
`Policy`, `Log` and `Gate`. All it hands over is a listener, so any other
sandbox that can do the same could use the Blackwall, and the crate can move to
its own repository without a rewrite.

[report]: https://cdn.openai.com/pdf/67869394-cb91-4c12-888c-5cbd85c7814c/OpenAI-Hugging-Face%20Incident-Technical-Report.pdf
[summary]: https://openai.com/index/hugging-face-model-evaluation-security-incident
