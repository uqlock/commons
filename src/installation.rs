//! The formats of an AppImage installation's root-owned configuration and state: the
//! update mode the user chose (`/etc/<name>/update.conf`) and what the root-owned
//! updater keeps between runs (`/var/lib/<name>/state.json`): the installed version,
//! the last accepted release manifest's serials, and the last check's time and outcome
//! (`docs/adr/0058-*`).
//!
//! Both files are written by root only and readable by everyone. The updater writes
//! them and the browser reads them (Settings), with this one parser. The state file is
//! also the mark that the updater made the installation: without it, the updater
//! refuses to touch `/opt/<name>`, which a package manager may own.

use crate::releases::Seen;
use serde::{Deserialize, Serialize};

/// How releases reach this installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// A systemd timer runs the updater daily, which installs new releases without
    /// asking (the default).
    Silent,
    /// The browser tells the user, who updates with one click (and the administrator
    /// password).
    Ask,
    /// The browser only tells the user.
    Notify,
}

impl Mode {
    /// Every mode.
    pub const ALL: [Mode; 3] = [Mode::Silent, Mode::Ask, Mode::Notify];

    /// The mode's word, in the configuration file and on the command line.
    pub fn name(self) -> &'static str {
        match self {
            Mode::Silent => "silent",
            Mode::Ask => "ask",
            Mode::Notify => "notify",
        }
    }

    /// The mode named exactly `name`.
    pub fn from_name(name: &str) -> Option<Mode> {
        Mode::ALL.into_iter().find(|m| m.name() == name)
    }
}

/// Largest configuration or state file read.
pub const MAX_FILE: usize = 16 * 1024;

/// The configuration file's contents for `mode`.
pub fn config_text(mode: Mode) -> String {
    format!(
        "# Written by the browser's updater; change it in the browser's settings.\nmode = {}\n",
        mode.name()
    )
}

/// Parses the configuration file: comment lines (`#`), blank lines and exactly one
/// `mode = <silent|ask|notify>` line.
pub fn parse_config(text: &str) -> Result<Mode, String> {
    let mut mode = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!(
                "the update configuration has the line {}",
                quoted(line)
            ));
        };
        if key.trim() != "mode" {
            return Err(format!(
                "the update configuration has the unknown key {}",
                quoted(key.trim())
            ));
        }
        let parsed = Mode::from_name(value.trim()).ok_or_else(|| {
            format!(
                "the update configuration's mode {} is not silent, ask or notify",
                quoted(value.trim())
            )
        })?;
        if mode.replace(parsed).is_some() {
            return Err("the update configuration names the mode twice".to_string());
        }
    }
    mode.ok_or_else(|| "the update configuration names no mode".to_string())
}

/// `text` quoted for an error message, cut short and with control characters escaped.
fn quoted(text: &str) -> String {
    let short: String = text.chars().take(100).collect();
    format!("{short:?}")
}

/// What the updater keeps between runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    /// The installed release's version.
    pub version: String,
    /// When it was installed (seconds since the epoch).
    pub installed: i64,
    /// The last release manifest accepted from the network, whose serial and
    /// delegation serial later ones must not go below.
    pub seen: Option<Seen>,
    /// The highest delegation serial seen, also from manifests embedded in AppImages
    /// installed since.
    pub delegation: u64,
    /// When the updater last fetched the manifest, and why that failed if it did.
    pub checked: Option<i64>,
    pub error: Option<String>,
    /// The newest release the last accepted manifest lists.
    pub newest: Option<String>,
}

/// Parses the state file.
pub fn parse_state(bytes: &[u8]) -> Result<State, String> {
    if bytes.len() > MAX_FILE {
        return Err(format!(
            "the updater's state is larger than {MAX_FILE} bytes"
        ));
    }
    serde_json::from_slice(bytes).map_err(|e| format!("the updater's state is not valid: {e}"))
}

/// The state file's contents; an error if it cannot be serialized.
pub fn state_bytes(state: &State) -> Result<Vec<u8>, String> {
    let mut out = serde_json::to_vec_pretty(state)
        .map_err(|e| format!("cannot serialize the updater's state: {e}"))?;
    out.push(b'\n');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_mode_round_trips_through_the_configuration_file() {
        for mode in Mode::ALL {
            assert_eq!(parse_config(&config_text(mode)), Ok(mode));
            assert_eq!(Mode::from_name(mode.name()), Some(mode));
        }
        assert_eq!(parse_config("mode=ask"), Ok(Mode::Ask));
        assert_eq!(
            parse_config("  mode =  notify  \n\n# c\n"),
            Ok(Mode::Notify)
        );
    }

    #[test]
    fn a_bad_configuration_is_refused_not_defaulted() {
        for text in [
            "",
            "# only a comment\n",
            "mode = Silent",
            "mode = loud",
            "mode = silent\nmode = ask",
            "mode silent",
            "url = https://example.org\nmode = silent",
        ] {
            assert!(parse_config(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn the_state_round_trips_and_refuses_unknown_fields() {
        let state = State {
            version: "1.2.3".into(),
            installed: 5,
            seen: Some(Seen {
                serial: 9,
                sha256: [3; 32],
                delegation: 2,
            }),
            delegation: 2,
            checked: Some(7),
            error: None,
            newest: Some("1.2.4".into()),
        };
        assert_eq!(parse_state(&state_bytes(&state).unwrap()), Ok(state));
        assert!(parse_state(br#"{"version":"1","installed":1,"seen":null,"delegation":0,"checked":null,"error":null,"newest":null,"extra":1}"#).is_err());
        assert!(parse_state(&vec![b' '; MAX_FILE + 1]).is_err());
    }
}
