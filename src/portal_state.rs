//! The portal's state, written where a host application can read it.
//!
//! A device raising a setup access point almost always has a second
//! screen on it — a signage display, a kiosk, an e-ink panel — and that
//! screen is the only way the generated passphrase reaches the person
//! standing in front of it: the passphrase is what gets you *onto* the
//! network, so it cannot be served over the network.
//!
//! That host application needs two facts, and historically had to work
//! for both: the credentials (by re-parsing the `WIFI:` payload out of
//! the QR text file) and whether a portal is running at all (by probing
//! the portal's own HTTP listener, which is bound scoped to the wireless
//! device precisely so that nothing on the customer's LAN — including a
//! sibling container — can reach it). Neither is a sound contract. This
//! file is: one atomic write, one documented schema, no HTTP.
//!
//! **`portal_active: true` is the liveness signal.** That file is
//! written once a portal run has committed to raising the access point, and removed when the
//! run ends, whatever the outcome. It is deliberately NOT written by the
//! runs that exit immediately because the device turned out to be online
//! — those runs are why the QR files, which are written before that check,
//! could never answer the question on their own.
//!
//! A `SIGKILL` leaves the file behind, and on a device whose access
//! point NetworkManager is still holding there is nothing else to
//! notice that from — measured on a Pi 5: kill the container and the
//! radio keeps broadcasting, so "is the gateway address up" still says
//! yes while nothing is serving the page. So the file carries a
//! heartbeat: `heartbeat_unix` is refreshed every
//! `heartbeat_interval_s` for as long as the portal is running, and a
//! file that has stopped beating is a portal that has stopped running,
//! whatever `portal_active` says.
//!
//! **One exception to "presence means a portal": a device that can never
//! host one.** A radio whose driver cannot run as an access point
//! (rtl8xxxu, say), no radio, one NetworkManager does not manage, or one
//! that is blocked ends the run in preflight with exit 3 or 4, before any
//! portal exists. Without a word from us the host's setup screen simply
//! never appears and the person in front of it is left guessing. So that
//! run writes this same file with `portal_active: false` and an
//! `unavailable` object saying why, and leaves it in place on exit — it
//! describes the hardware, not a process, and the host needs it most
//! while nothing is running. The next run whose preflight finds a radio
//! able to host a portal removes it (or replaces it with a live portal).
//! A run that cannot decide, NetworkManager being unreachable, leaves it
//! as it was. This is what took `schema` to 2: presence alone stopped
//! meaning "a portal is live", and `portal_active` is now the answer.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tracing::{error, info, warn};

use crate::nm::NetworkError;
use crate::private_file;
use crate::qr;
use crate::secret::Secret;
use crate::ssid::Ssid;

/// Bumped only for a change a consumer must be told about: a removed
/// field, or a field whose meaning changes. Adding a field does not bump
/// it, so parse leniently and ignore what you do not know.
///
/// 2: the file may exist with `portal_active: false` (see
/// [`UnavailableState`]), so its presence is no longer the whole answer.
pub const SCHEMA: u32 = 2;

/// How often the heartbeat is refreshed.
///
/// Short enough that a consumer polling every few seconds notices a
/// dead portal within one screen refresh, long enough that an hour-long
/// session is a few hundred small writes rather than a reason to worry
/// about an SD card.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

/// How the access point is protected, as a stable string rather than a
/// shape a consumer has to infer from which fields are null.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Security {
    /// WPA2-PSK or WPA3-SAE: there is a passphrase, and it is below.
    Wpa,
    /// `--insecure-open-portal`: no passphrase, nothing to display.
    Open,
}

impl fmt::Display for Security {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Security::Wpa => write!(f, "wpa"),
            Security::Open => write!(f, "open"),
        }
    }
}

/// One portal run, as JSON.
///
/// Field order here is the field order on disk, which is worth keeping
/// stable: the file is read by people as well as programs, and the first
/// thing anyone wants is what to type into a phone.
#[derive(Debug, Clone, Serialize)]
pub struct PortalState {
    pub schema: u32,
    /// Always `true` for a live portal. It is written out rather than
    /// implied so that a consumer which reads a partial or substituted
    /// file fails closed instead of treating "parsed at all" as "live" —
    /// and, since schema 2, because a file saying no portal is possible
    /// ([`UnavailableState`]) carries `false` here.
    pub portal_active: bool,
    /// The name on the air, suffix included — not the configured prefix.
    pub ssid: String,
    pub security: Security,
    /// `None` for an open access point.
    pub passphrase: Option<String>,
    /// The `WIFI:` payload, so a host application can render the join QR
    /// at whatever size its screen wants without re-deriving the escaping
    /// rules. `None` for an open access point, which has nothing to join
    /// with.
    pub qr_payload: Option<String>,
    /// Where the portal answers, for the "or open this address" line that
    /// every setup screen ends up needing.
    pub portal_url: String,
    /// The address the portal is reachable on, which is `--portal-gateway`
    /// — configurable, so a consumer that hardcodes the default will be
    /// wrong on any deployment that moved it.
    pub gateway: String,
    /// The interface that address is on.
    ///
    /// Published because `gateway` alone does not identify the portal.
    /// A host application showing "you can reach this device at ..."
    /// has to drop the setup address from that list, and an address
    /// matched by number alone is ambiguous: 192.168.42.1 is also a
    /// perfectly ordinary LAN address, and a device whose own ethernet
    /// holds it would hide its real address from its own operator. The
    /// pair is unambiguous, because this is the device the portal is
    /// actually on — auto-detected or `--portal-interface`, resolved,
    /// not the flag's raw value.
    pub interface: String,
    pub port: u16,
    /// Unix seconds, fixed for the run.
    pub started_at_unix: u64,
    /// Unix seconds, refreshed every [`HEARTBEAT_INTERVAL`] for as long
    /// as the portal is up. This is the liveness signal that survives a
    /// process killed too hard to remove its own file.
    pub heartbeat_unix: u64,
    /// How often the field above is refreshed, so a consumer can set its
    /// staleness bound from the contract rather than from a constant it
    /// copied out of this README and that we later changed.
    pub heartbeat_interval_s: u64,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

impl PortalState {
    pub fn new(
        ssid: &Ssid,
        passphrase: Option<&Secret>,
        portal_url: String,
        gateway: std::net::Ipv4Addr,
        interface: &str,
        port: u16,
    ) -> Self {
        let (security, secret, payload) = match passphrase {
            Some(p) => (
                Security::Wpa,
                Some(p.expose().to_owned()),
                Some(qr::wifi_payload(ssid, p, false)),
            ),
            None => (Security::Open, None, None),
        };

        Self {
            schema: SCHEMA,
            portal_active: true,
            ssid: ssid.to_display_string(),
            security,
            passphrase: secret,
            qr_payload: payload,
            portal_url,
            gateway: gateway.to_string(),
            interface: interface.to_owned(),
            port,
            started_at_unix: now_unix(),
            heartbeat_unix: now_unix(),
            heartbeat_interval_s: HEARTBEAT_INTERVAL.as_secs(),
        }
    }

    /// Write the file and return a guard that removes it again.
    ///
    /// Best-effort by design: a host application that cannot be told the
    /// credentials is a degraded setup experience, while refusing to
    /// raise the access point over it would be no setup experience at
    /// all. Failures are logged at ERROR and the run continues.
    pub fn publish(self, path: &Path) -> Option<StateFile> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
            && let Err(e) = private_file::create_dir(parent)
        {
            error!(
                error = %e,
                path = %parent.display(),
                "could not create the state file's directory"
            );
            return None;
        }

        // Pretty-printed: the other reader of this file is a person with
        // `cat`, debugging why a screen is not showing a passphrase.
        let mut json = match serde_json::to_vec_pretty(&self) {
            Ok(j) => j,
            Err(e) => {
                error!(error = %e, "could not serialise the portal state");
                return None;
            }
        };
        json.push(b'\n');

        // Carries the passphrase in plain text, so it is written like the
        // QR files: 0640, atomically, and never through a symlink planted
        // at the target.
        match private_file::write(path, &json) {
            Ok(()) => {
                info!(path = %path.display(), "wrote the portal state file");
                Some(StateFile {
                    path: path.to_path_buf(),
                    state: self,
                })
            }
            Err(e) => {
                error!(error = %e, path = %path.display(), "could not write the portal state file");
                None
            }
        }
    }
}

/// Removes the state file when the portal run ends.
///
/// A guard rather than a call at the end of `run()`: the run has several
/// exits, including the error paths, and a file saying a portal is live
/// after one of them is exactly the failure this whole mechanism exists
/// to prevent.
#[derive(Debug)]
pub struct StateFile {
    path: PathBuf,
    state: PortalState,
}

impl StateFile {
    /// Rewrite the file with a fresh `heartbeat_unix`.
    ///
    /// A whole rewrite rather than touching the mtime: it goes through
    /// the same atomic, 0640, symlink-safe path as the first write, and
    /// it keeps the liveness signal visible to the other reader of this
    /// file — a person with `cat`, wondering whether the portal they
    /// cannot reach is actually running.
    pub fn beat(&self) {
        let mut state = self.state.clone();
        state.heartbeat_unix = now_unix();

        let Ok(mut json) = serde_json::to_vec_pretty(&state) else {
            return;
        };
        json.push(b'\n');

        if let Err(e) = private_file::write(&self.path, &json) {
            // Debug, not warn: a consumer reading a stale heartbeat
            // will decide the portal is gone, which is the same
            // conclusion this failure points at, and a portal that
            // cannot write for fifteen minutes would otherwise fill the
            // journal with sixty identical lines.
            tracing::debug!(
                error = %e,
                path = %self.path.display(),
                "could not refresh the portal state heartbeat"
            );
        }
    }
}

impl Drop for StateFile {
    fn drop(&mut self) {
        match std::fs::remove_file(&self.path) {
            Ok(()) => info!(path = %self.path.display(), "removed the portal state file"),
            // Already gone is the normal outcome of an operator clearing
            // the directory, and nothing to report.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => warn!(
                error = %e,
                path = %self.path.display(),
                "could not remove the portal state file; a consumer may \
                 believe the portal is still up"
            ),
        }
    }
}

/// Why no portal is possible on this device, as a stable identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnavailableCode {
    /// No WiFi device was found. Exit 3.
    NoWifiDevice,
    /// The adapter's driver does not support access-point mode. Exit 4.
    ApUnsupported,
    /// NetworkManager does not manage the adapter. Exit 4.
    Unmanaged,
    /// rfkill or a hardware switch blocks the radio. Exit 4.
    RadioBlocked,
}

/// The reason, as the `unavailable` object.
#[derive(Debug, Clone, Serialize)]
pub struct Unavailable {
    pub code: UnavailableCode,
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
}

/// The state file of a run that found no portal is possible here.
///
/// Field order is the order on disk, matching [`PortalState`] where the
/// two overlap so that a consumer — or a person with `cat` — sees
/// `portal_active` first either way.
#[derive(Debug, Clone, Serialize)]
pub struct UnavailableState {
    pub schema: u32,
    /// Always `false` in this document.
    pub portal_active: bool,
    pub unavailable: Unavailable,
    /// Unix seconds when this run reached the conclusion.
    pub observed_at_unix: u64,
}

impl UnavailableState {
    /// The document for `e`, or `None` when `e` is not a fact about the
    /// hardware and so says nothing about whether a portal is possible.
    pub fn from_error(e: &NetworkError, exit_code: u8) -> Option<Self> {
        let (code, interface, driver) = match e {
            NetworkError::NoWifiDevice => (UnavailableCode::NoWifiDevice, None, None),
            NetworkError::ApUnsupported { interface, driver } => (
                UnavailableCode::ApUnsupported,
                Some(interface.clone()),
                Some(driver.clone()).filter(|d| !d.is_empty()),
            ),
            NetworkError::Unmanaged(interface) => {
                (UnavailableCode::Unmanaged, Some(interface.clone()), None)
            }
            NetworkError::RadioBlocked => (UnavailableCode::RadioBlocked, None, None),
            _ => return None,
        };
        Some(Self {
            schema: SCHEMA,
            portal_active: false,
            unavailable: Unavailable {
                code,
                message: e.to_string(),
                interface,
                driver,
                exit_code,
            },
            observed_at_unix: now_unix(),
        })
    }

    /// Write the file, and deliberately return no guard: it is meant to
    /// outlive the run. Best-effort like [`PortalState::publish`].
    pub fn publish(&self, path: &Path) {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
            && let Err(e) = private_file::create_dir(parent)
        {
            error!(
                error = %e,
                path = %parent.display(),
                "could not create the state file's directory"
            );
            return;
        }
        let mut json = match serde_json::to_vec_pretty(self) {
            Ok(j) => j,
            Err(e) => {
                error!(error = %e, "could not serialise the unavailable state");
                return;
            }
        };
        json.push(b'\n');
        match private_file::write(path, &json) {
            Ok(()) => info!(
                path = %path.display(),
                code = ?self.unavailable.code,
                "wrote the state file: no portal is possible on this device"
            ),
            Err(e) => error!(
                error = %e,
                path = %path.display(),
                "could not write the state file"
            ),
        }
    }
}

/// Remove a state file an earlier run left behind: this run's preflight
/// found a radio that can host a portal, so a "no portal is possible"
/// file no longer holds — and no live portal can own the file yet, since
/// this is called before one is published.
pub fn clear(path: &Path) {
    match std::fs::remove_file(path) {
        Ok(()) => info!(path = %path.display(), "removed a state file left by an earlier run"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => warn!(
            error = %e,
            path = %path.display(),
            "could not remove an earlier run's state file; the host may \
             still report that no portal is possible"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::net::Ipv4Addr;
    use std::os::unix::fs::PermissionsExt;

    /// A scratch directory unique to one test, removed on drop. Matches
    /// private_file's, rather than pulling in a crate.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(test: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "wifi-connect-portal-state-{}-{test}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Scratch(p)
        }

        fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn wpa_state() -> PortalState {
        PortalState::new(
            &Ssid::from("Anthias Setup-G4VV"),
            Some(&Secret::new("brave-plum-42")),
            "http://192.168.42.1:8000/".to_owned(),
            Ipv4Addr::new(192, 168, 42, 1),
            "wlan0",
            8000,
        )
    }

    fn read_json(path: &Path) -> serde_json::Value {
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    /// The contract, field by field. This test is the schema: a change
    /// that breaks it is a change every consumer has to be told about.
    #[test]
    fn the_file_carries_what_a_setup_screen_needs() {
        let dir = Scratch::new("contract");
        let path = dir.join("state.json");

        let guard = wpa_state().publish(&path).expect("should have written");
        let v = read_json(&path);

        assert_eq!(v["schema"], 2);
        assert_eq!(v["portal_active"], true);
        assert!(v.get("unavailable").is_none());
        assert_eq!(v["ssid"], "Anthias Setup-G4VV");
        assert_eq!(v["security"], "wpa");
        assert_eq!(v["passphrase"], "brave-plum-42");
        assert_eq!(v["portal_url"], "http://192.168.42.1:8000/");
        assert_eq!(v["gateway"], "192.168.42.1");
        assert_eq!(v["interface"], "wlan0");
        assert_eq!(v["port"], 8000);
        assert!(v["started_at_unix"].as_u64().unwrap() > 1_700_000_000);
        assert_eq!(v["heartbeat_unix"], v["started_at_unix"]);
        assert_eq!(v["heartbeat_interval_s"], HEARTBEAT_INTERVAL.as_secs());

        // The payload is the one a phone would scan, not a second
        // rendering of the credentials that could disagree with them.
        assert_eq!(
            v["qr_payload"],
            "WIFI:T:WPA;S:Anthias Setup-G4VV;P:brave-plum-42;H:false;;"
        );

        drop(guard);
    }

    /// A deployment that moved the portal off the default address must
    /// not be described with the default. The whole point of publishing
    /// these is that a consumer never has to assume them.
    #[test]
    fn a_relocated_portal_reports_where_it_actually_is() {
        let dir = Scratch::new("relocated");
        let path = dir.join("state.json");

        let _guard = PortalState::new(
            &Ssid::from("Anthias Setup-G4VV"),
            Some(&Secret::new("brave-plum-42")),
            "http://10.77.0.1:9000/".to_owned(),
            Ipv4Addr::new(10, 77, 0, 1),
            "wlan1",
            9000,
        )
        .publish(&path);

        let v = read_json(&path);
        assert_eq!(v["gateway"], "10.77.0.1");
        assert_eq!(v["interface"], "wlan1");
        assert_eq!(v["port"], 9000);
        assert_eq!(v["portal_url"], "http://10.77.0.1:9000/");
    }

    /// The SSID written is the one on the air, suffix and all — a consumer
    /// printing the configured prefix would send someone looking for a
    /// network that is not being broadcast.
    #[test]
    fn the_ssid_is_the_one_on_the_air() {
        let dir = Scratch::new("ssid");
        let path = dir.join("state.json");
        let ssid = Ssid::from(crate::ssid::with_random_suffix("Anthias Setup", 4).as_str());

        let _guard = PortalState::new(
            &ssid,
            Some(&Secret::new("x".repeat(14))),
            "http://192.168.42.1:8000/".to_owned(),
            Ipv4Addr::new(192, 168, 42, 1),
            "wlan0",
            8000,
        )
        .publish(&path);

        let v = read_json(&path);
        assert_eq!(v["ssid"], ssid.to_display_string());
        assert_ne!(v["ssid"], "Anthias Setup");
    }

    /// An open portal has nothing to display and must not pretend
    /// otherwise: a screen that renders a `null` passphrase as "null" is
    /// a support call, but one that is told `security: open` can say so.
    #[test]
    fn an_open_portal_reports_no_passphrase() {
        let dir = Scratch::new("open");
        let path = dir.join("state.json");

        let _guard = PortalState::new(
            &Ssid::from("Anthias Setup-G4VV"),
            None,
            "http://192.168.42.1:8000/".to_owned(),
            Ipv4Addr::new(192, 168, 42, 1),
            "wlan0",
            8000,
        )
        .publish(&path);

        let v = read_json(&path);
        assert_eq!(v["security"], "open");
        assert!(v["passphrase"].is_null());
        assert!(v["qr_payload"].is_null());
        assert_eq!(v["portal_active"], true);
    }

    /// It holds a WPA passphrase in plain text. Same handling as the QR
    /// files, for the same reason.
    #[test]
    fn the_file_is_written_as_a_credential() {
        let dir = Scratch::new("perms");
        let path = dir.join("state.json");

        let _guard = wpa_state().publish(&path);

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640, "mode was {mode:o}");
    }

    /// Presence is the liveness signal, so the removal is the half that
    /// matters: a file left behind says "a portal is up" to every
    /// consumer, forever.
    #[test]
    fn the_file_goes_away_when_the_run_ends() {
        let dir = Scratch::new("drop");
        let path = dir.join("state.json");

        let guard = wpa_state().publish(&path).expect("should have written");
        assert!(path.exists());

        drop(guard);
        assert!(!path.exists(), "the state file outlived the portal run");
    }

    /// Dropping twice, or after an operator cleared the directory, is not
    /// an error worth reporting — and must not panic in a Drop.
    #[test]
    fn removing_a_file_that_is_already_gone_is_quiet() {
        let dir = Scratch::new("gone");
        let path = dir.join("state.json");

        let guard = wpa_state().publish(&path).expect("should have written");
        fs::remove_file(&path).unwrap();
        drop(guard);
    }

    /// The directory is the integrator's — a volume mount, a tmpfs — and
    /// may not exist yet on a first boot.
    #[test]
    fn a_missing_directory_is_created() {
        let dir = Scratch::new("mkdir");
        let path = dir.join("nested/deeper/state.json");

        let _guard = wpa_state().publish(&path).expect("should have written");
        assert!(path.exists());
    }

    /// A state file that cannot be written must not stop the access point
    /// going up: no credentials on the screen is bad, no setup portal at
    /// all is worse.
    #[test]
    fn an_unwritable_path_is_survivable() {
        let dir = Scratch::new("unwritable");
        let blocker = dir.join("state.json");
        // A directory where the file should go: write() cannot replace it.
        fs::create_dir(&blocker).unwrap();

        assert!(
            wpa_state().publish(&blocker).is_none(),
            "should have reported failure rather than claiming a live portal"
        );
    }

    /// The liveness signal that survives a process killed too hard to
    /// clean up after itself. Measured on a Pi 5: SIGKILL the portal
    /// and NetworkManager keeps the access point raised, so nothing
    /// outside the file can tell that the page died.
    #[test]
    fn a_beat_moves_the_heartbeat_and_nothing_else() {
        let dir = Scratch::new("beat");
        let path = dir.join("state.json");

        let guard = wpa_state().publish(&path).expect("should have written");
        let before = read_json(&path);

        // The stamp is whole seconds, so a beat in the same second is
        // indistinguishable by value; set it back and watch it return.
        let mut stale = guard.state.clone();
        stale.heartbeat_unix = 1_700_000_000;
        let mut json = serde_json::to_vec_pretty(&stale).unwrap();
        json.push(b'\n');
        private_file::write(&path, &json).unwrap();
        assert_eq!(read_json(&path)["heartbeat_unix"], 1_700_000_000);

        guard.beat();
        let after = read_json(&path);

        assert!(
            after["heartbeat_unix"].as_u64().unwrap() > 1_700_000_000,
            "the beat did not refresh the stamp"
        );
        // Everything a consumer reads must be untouched by a beat.
        for field in [
            "schema",
            "portal_active",
            "ssid",
            "security",
            "passphrase",
            "qr_payload",
            "portal_url",
            "gateway",
            "port",
            "started_at_unix",
        ] {
            assert_eq!(after[field], before[field], "a beat changed {field}");
        }
    }

    /// A beat goes through the same guarded write as the first one: it
    /// runs every fifteen seconds for the life of a portal, so a
    /// weaker path here would undo the protection on every run.
    #[test]
    fn a_beat_keeps_the_credential_permissions() {
        let dir = Scratch::new("beat-perms");
        let path = dir.join("state.json");

        let guard = wpa_state().publish(&path).expect("should have written");
        guard.beat();

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640, "mode was {mode:o}");
    }

    /// Read by people as well as programs.
    #[test]
    fn the_file_is_pretty_printed_and_newline_terminated() {
        let dir = Scratch::new("pretty");
        let path = dir.join("state.json");

        let _guard = wpa_state().publish(&path);

        let text = fs::read_to_string(&path).unwrap();
        assert!(text.ends_with("}\n"), "no trailing newline: {text:?}");
        assert!(text.contains("\n  \"ssid\""), "not indented: {text:?}");
    }

    /// The contract for a device that can never host a portal — the
    /// case from the field report (WIFI-CONNECT-C: rtl8xxxu on wlan0).
    #[test]
    fn an_adapter_without_ap_mode_is_reported_with_its_driver() {
        let dir = Scratch::new("ap-unsupported");
        let path = dir.join("state.json");
        let e = NetworkError::ApUnsupported {
            interface: "wlan0".into(),
            driver: "rtl8xxxu".into(),
        };

        UnavailableState::from_error(&e, 4).unwrap().publish(&path);
        let v = read_json(&path);

        assert_eq!(v["schema"], 2);
        assert_eq!(v["portal_active"], false);
        let u = &v["unavailable"];
        assert_eq!(u["code"], "ap-unsupported");
        assert_eq!(
            u["message"],
            "the WiFi adapter wlan0 cannot operate as an access point (driver: rtl8xxxu)"
        );
        assert_eq!(u["interface"], "wlan0");
        assert_eq!(u["driver"], "rtl8xxxu");
        assert_eq!(u["exit_code"], 4);
        assert!(v["observed_at_unix"].as_u64().unwrap() > 1_700_000_000);
        // Nothing a consumer could mistake for a portal to join.
        for field in [
            "ssid",
            "passphrase",
            "qr_payload",
            "portal_url",
            "heartbeat_unix",
        ] {
            assert!(v.get(field).is_none(), "{field} present");
        }
        // Same protection as a live state file.
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640, "mode was {mode:o}");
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
            let s = UnavailableState::from_error(&e, 4).unwrap();
            let v = serde_json::to_value(&s).unwrap();
            assert_eq!(v["unavailable"]["code"], code, "{e}");
        }
    }

    /// An empty driver string is "unknown", not a driver called "".
    #[test]
    fn an_unknown_driver_is_null() {
        let e = NetworkError::ApUnsupported {
            interface: "wlan0".into(),
            driver: String::new(),
        };
        let v = serde_json::to_value(UnavailableState::from_error(&e, 4).unwrap()).unwrap();
        assert!(v["unavailable"]["driver"].is_null());
    }

    /// Failures someone can fix, or that leave the question undecided,
    /// say nothing about the hardware and must not overwrite the file.
    #[test]
    fn other_failures_are_not_hardware_facts() {
        for e in [
            NetworkError::Unreachable("bus".into()),
            NetworkError::ApFailed("x".into()),
            NetworkError::PortalUnavailable("in use".into()),
            NetworkError::Other("x".into()),
        ] {
            assert!(UnavailableState::from_error(&e, 1).is_none(), "{e}");
        }
    }

    /// A live portal replaces an earlier "unavailable" outright: it is
    /// the same path, and the guard then removes it on exit as usual.
    #[test]
    fn a_live_portal_replaces_an_unavailable_state() {
        let dir = Scratch::new("replace");
        let path = dir.join("state.json");
        UnavailableState::from_error(&NetworkError::RadioBlocked, 4)
            .unwrap()
            .publish(&path);

        let guard = wpa_state().publish(&path).expect("should have written");
        let v = read_json(&path);
        assert_eq!(v["portal_active"], true);
        assert!(v.get("unavailable").is_none());

        drop(guard);
        assert!(!path.exists());
    }

    #[test]
    fn clearing_removes_the_file_and_tolerates_its_absence() {
        let dir = Scratch::new("clear");
        let path = dir.join("state.json");
        UnavailableState::from_error(&NetworkError::NoWifiDevice, 3)
            .unwrap()
            .publish(&path);
        assert!(path.exists());
        clear(&path);
        assert!(!path.exists());
        clear(&path);
    }
}
