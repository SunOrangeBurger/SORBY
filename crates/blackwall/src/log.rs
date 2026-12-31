//! A record of every decision, one JSON object per line.

use std::fs::{File, OpenOptions};
use std::io::{Error, Result, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

/// An agent chooses the target it asks for, so keep one entry small.
const MAX_TARGET_CHARS: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// The policy allows it. Written before anything is connected.
    Allowed,
    /// Blocked by the wall.
    Denied,
    /// Allowed, but the connection couldn't be made.
    Failed,
    /// An allowed connection ended.
    Closed,
}

#[derive(Debug, Serialize)]
pub struct Event<'a> {
    pub zone: &'a str,
    pub verdict: Verdict,
    /// What the box asked for, as it wrote it. Untrusted text.
    pub target: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Bytes that left the box. Only on `closed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent: Option<u64>,
    /// Bytes that entered the box. Only on `closed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub received: Option<u64>,
}

/// Give each zone its own log, so one zone can't use up another's space.
pub struct Log {
    state: Mutex<State>,
    max_bytes: u64,
}

struct State {
    file: File,
    written: u64,
}

impl Log {
    /// Opens `path` for appending. Once it holds `max_bytes`, every write
    /// fails, and a gate that can't write to its log refuses everything.
    pub fn open(path: &Path, max_bytes: u64) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        let written = file.metadata()?.len();
        Ok(Log {
            state: Mutex::new(State { file, written }),
            max_bytes,
        })
    }

    pub fn write(&self, event: &Event) -> Result<()> {
        #[derive(Serialize)]
        struct Line<'a> {
            unix_ms: u128,
            #[serde(flatten)]
            event: Event<'a>,
        }
        let end = event
            .target
            .char_indices()
            .nth(MAX_TARGET_CHARS)
            .map_or(event.target.len(), |(i, _)| i);
        let mut line = serde_json::to_vec(&Line {
            unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            event: Event {
                target: &event.target[..end],
                reason: event.reason.clone(),
                ..*event
            },
        })?;
        line.push(b'\n');

        let mut state = self
            .state
            .lock()
            .map_err(|_| Error::other("the log is broken"))?;
        if state.written + line.len() as u64 > self.max_bytes {
            return Err(Error::other("the log is full"));
        }
        state.file.write_all(&line)?;
        state.written += line.len() as u64;
        Ok(())
    }
}
