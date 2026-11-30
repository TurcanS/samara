//! The helper's status lines (docs/HELPER.md §1): one JSON object per line on its stdout,
//! tagged by `state`. The helper writes them with [`Msg::line`], the client reads them with
//! [`Msg::parse`]; neither side spells a key by hand.

use serde::{Deserialize, Deserializer, Serialize};

/// The session's radio layout, as the helper reports it in `up`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Wi-Fi stays connected; AWDL uses its channel.
    Shared,
    /// Wi-Fi paused for the session; AWDL has the radio.
    Borrow,
    /// Anything an older or newer helper may say.
    #[serde(other)]
    Unknown,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::Borrow => "borrow",
            Self::Unknown => "?",
        }
    }
}

/// Why bring-up failed, when the helper knows: clients map it to their own error codes
/// instead of matching words in `message`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Another session holds the helper's lock.
    Busy,
    #[serde(other)]
    Other,
}

/// One status line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Msg {
    /// Information for the user (Wi-Fi paused, stock driver loaded).
    Notice { message: String },
    /// Something is degraded; the session continues.
    Warning { message: String },
    /// The Python helper's word for a degraded fallback.
    Fallback { message: String },
    /// A peer would be better met on this channel (borrow mode; `channel::Hint`).
    Prefer { channel: u32 },
    /// Do injected frames leave the driver.
    InjectCheck { ok: Option<bool>, kernel: String },
    /// AWDL is running.
    Up {
        #[serde(default)]
        api: u32,
        #[serde(default = "awdl0")]
        iface: String,
        mode: Mode,
        #[serde(deserialize_with = "number_or_text")]
        channel: u32,
        #[serde(default)]
        ble: bool,
        #[serde(default)]
        active: bool,
        #[serde(default)]
        wifi_channel: Option<u32>,
        #[serde(default)]
        second_channel: Option<u32>,
    },
    /// Bring-up failed, or the running session ended on a failure. Teardown follows.
    Error {
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<ErrorCode>,
    },
    /// Teardown finished (the last line of `up`).
    Down,
    /// The answer to `recover`: the restore steps that ran.
    Recovered { steps: Vec<String> },
    /// Anything that is not one of the above (a plain text line, a `probe` answer, a state a
    /// newer helper added): the text, for a log.
    #[serde(skip)]
    Other(String),
}

fn awdl0() -> String {
    "awdl0".into()
}

/// The Python helper sent the channel as text in places.
fn number_or_text<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum N {
        Num(u32),
        Text(String),
    }
    match N::deserialize(d)? {
        N::Num(n) => Ok(n),
        N::Text(t) => t.trim().parse().map_err(serde::de::Error::custom),
    }
}

impl Msg {
    pub fn error(message: impl Into<String>) -> Self {
        Self::Error { message: message.into(), code: None }
    }

    /// The line the helper writes (without the newline).
    pub fn line(&self) -> String {
        match self {
            Self::Other(text) => text.clone(),
            m => serde_json::to_string(m).unwrap_or_default(),
        }
    }

    /// A line from the helper. Never fails: what is not a known message is `Other`.
    pub fn parse(line: &str) -> Self {
        serde_json::from_str(line).unwrap_or_else(|_| Self::Other(line.trim().to_string()))
    }
}
