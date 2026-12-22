//! Why this device cannot host a setup portal, written where a host
//! application can read it.
//!
//! `--state-file` answers "is a portal up, and how do I join it". It has
//! nothing to say about a device that will never raise one: a radio that
//! cannot run in access-point mode (rtl8xxxu, most USB dongles on older
//! kernels), no radio at all, a radio NetworkManager does not manage, or
//! one that is rfkill-blocked. Those runs end in preflight with exit 3 or
//! 4, before the state file is written, so the host's setup screen simply
//! never appears and the person in front of the device is left guessing.
//!
//! This file is the missing half: one small JSON document with a stable
//! `code` a host can switch on, plus the interface and driver to show.
//!
//! **It describes the latest decided preflight, not the process.** It is
//! written when a run ends on one of those hardware facts, and removed as
//! soon as a later run finds a radio that *can* host a portal (whether or
//! not a portal then turns out to be needed). A run that cannot decide —
//! NetworkManager unreachable — leaves it alone, because it has learned
//! nothing that would make the last answer wrong. Unlike `state.json` it
//! is therefore deliberately left behind on exit: the fact it reports is
//! the steady state of the hardware, and the host needs it most while
//! nothing is running.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tracing::{debug, error, info, warn};

use crate::nm::NetworkError;
use crate::private_file;

/// Bumped only for a change a consumer must be told about: a removed
/// field, a renamed `code`, or a field whose meaning changes. Adding a
/// field or a new `code` does not bump it, so treat an unknown `code` as
/// "cannot host a portal, reason not understood" and show `message`.
pub const SCHEMA: u32 = 1;

/// The reason, as a stable identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Code {
    /// No WiFi device was found. Exit 3.
    NoWifiDevice,
    /// The adapter's driver does not support access-point mode. Exit 4.
    ApUnsupported,
    /// NetworkManager does not manage the adapter. Exit 4.
    Unmanaged,
    /// rfkill or a hardware switch blocks the radio. Exit 4.
    RadioBlocked,
}

/// The document on disk.
#[derive(Debug, Clone, Serialize)]
pub struct HostStatus {
    pub schema: u32,
    /// Always `false` in a file that exists; written out so that a host
    /// reading it never has to infer the answer from the file's presence.
    pub portal_possible: bool,
    pub code: Code,
    /// A one-line English explanation, the same text the log carries.
    /// For display as a fallback; switch on `code`, not on this.
    pub message: String,
    /// The adapter concerned, when there is one.
    pub interface: Option<String>,
    /// Its kernel driver, when known: what a person needs to look up
    /// whether a different adapter would work.
    pub driver: Option<String>,
    /// The process exit code the run ended with (3 or 4).
    pub exit_code: u8,
    /// Unix seconds when this run reached the conclusion.
    pub observed_at_unix: u64,
}

impl HostStatus {
    /// The status for `e`, or `None` when `e` is not a fact about the
    /// hardware and so says nothing about whether a portal is possible.
    pub fn from_error(e: &NetworkError, exit_code: u8) -> Option<Self> {
        let (code, interface, driver) = match e {
            NetworkError::NoWifiDevice => (Code::NoWifiDevice, None, None),
            NetworkError::ApUnsupported { interface, driver } => (
                Code::ApUnsupported,
                Some(interface.clone()),
                Some(driver.clone()).filter(|d| !d.is_empty()),
            ),
            NetworkError::Unmanaged(interface) => (Code::Unmanaged, Some(interface.clone()), None),
            NetworkError::RadioBlocked => (Code::RadioBlocked, None, None),
            _ => return None,
        };
        Some(Self {
            schema: SCHEMA,
            portal_possible: false,
            code,
            message: e.to_string(),
            interface,
            driver,
            exit_code,
            observed_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or_default(),
        })
    }

    /// Write the file. Best-effort: failing to tell the host is logged and
    /// changes nothing else about the run.
    pub fn publish(&self, path: &Path) {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
            && let Err(e) = private_file::create_dir(parent)
        {
            error!(error = %e, path = %parent.display(), "could not create the status file's directory");
            return;
        }
        let mut json = match serde_json::to_vec_pretty(self) {
            Ok(j) => j,
            Err(e) => {
                error!(error = %e, "could not serialise the host status");
                return;
            }
        };
        json.push(b'\n');
        match private_file::write(path, &json) {
            Ok(()) => info!(path = %path.display(), code = ?self.code, "wrote the status file"),
            Err(e) => error!(error = %e, path = %path.display(), "could not write the status file"),
        }
    }
}

/// Remove a status file left by an earlier run: this one found a radio
/// that can host a portal.
pub fn clear(path: &Path) {
    match std::fs::remove_file(path) {
        Ok(()) => {
            info!(path = %path.display(), "removed the status file; the radio can host a portal")
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            debug!(path = %path.display(), "no status file to remove");
        }
        Err(e) => warn!(
            error = %e,
            path = %path.display(),
            "could not remove the status file; the host may still report that \
             no portal is possible"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(test: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "wifi-connect-host-status-{}-{test}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Scratch(p)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn read_json(path: &Path) -> serde_json::Value {
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    /// The contract, field by field — the case from the field report
    /// (WIFI-CONNECT-C: rtl8xxxu on wlan0). This test is the schema.
    #[test]
    fn an_adapter_without_ap_mode_is_reported_with_its_driver() {
        let dir = Scratch::new("ap-unsupported");
        let path = dir.0.join("status.json");
        let e = NetworkError::ApUnsupported {
            interface: "wlan0".into(),
            driver: "rtl8xxxu".into(),
        };

        HostStatus::from_error(&e, 4).unwrap().publish(&path);
        let v = read_json(&path);

        assert_eq!(v["schema"], 1);
        assert_eq!(v["portal_possible"], false);
        assert_eq!(v["code"], "ap-unsupported");
        assert_eq!(
            v["message"],
            "the WiFi adapter wlan0 cannot operate as an access point (driver: rtl8xxxu)"
        );
        assert_eq!(v["interface"], "wlan0");
        assert_eq!(v["driver"], "rtl8xxxu");
        assert_eq!(v["exit_code"], 4);
        assert!(v["observed_at_unix"].as_u64().unwrap() > 1_700_000_000);
    }

    #[test]
    fn every_hardware_fact_has_a_stable_code() {
        let cases = [
            (NetworkError::NoWifiDevice, "no-wifi-device"),
            (
                NetworkError::ApUnsupported {
                    interface: "wlan0".into(),
                    driver: String::new(),
                },
                "ap-unsupported",
            ),
            (NetworkError::Unmanaged("wlan0".into()), "unmanaged"),
            (NetworkError::RadioBlocked, "radio-blocked"),
        ];
        for (e, code) in cases {
            let s = HostStatus::from_error(&e, 4).unwrap();
            assert_eq!(serde_json::to_value(&s).unwrap()["code"], code, "{e}");
        }
    }

    /// An empty driver string is "unknown", not a driver called "".
    #[test]
    fn an_unknown_driver_is_null() {
        let e = NetworkError::ApUnsupported {
            interface: "wlan0".into(),
            driver: String::new(),
        };
        let v = serde_json::to_value(HostStatus::from_error(&e, 4).unwrap()).unwrap();
        assert!(v["driver"].is_null());
    }

    /// Failures someone can fix, or that leave the question undecided,
    /// say nothing about the hardware and must not produce a status.
    #[test]
    fn other_failures_are_not_hardware_facts() {
        for e in [
            NetworkError::Unreachable("bus".into()),
            NetworkError::ApFailed("x".into()),
            NetworkError::PortalUnavailable("in use".into()),
            NetworkError::Other("x".into()),
        ] {
            assert!(HostStatus::from_error(&e, 1).is_none(), "{e}");
        }
    }

    #[test]
    fn clearing_removes_the_file_and_tolerates_its_absence() {
        let dir = Scratch::new("clear");
        let path = dir.0.join("status.json");
        HostStatus::from_error(&NetworkError::RadioBlocked, 4)
            .unwrap()
            .publish(&path);
        assert!(path.exists());
        clear(&path);
        assert!(!path.exists());
        clear(&path);
    }
}
