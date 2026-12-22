//! Command line and environment.
//!
//! Upstream's eight flags all keep working, name, short form and
//! environment variable alike. Dropping flags from a tool people are
//! migrating *from* is how you make migration not happen, so every one of
//! them is honoured even where we would have named it differently.
//!
//! Environment variables are accepted under both the legacy bare names
//! (`PORTAL_SSID`) and a `WIFI_CONNECT_`-prefixed form. The prefix matters
//! in a container, where the environment is shared with other services and
//! a bare `PORTAL_SSID` could plausibly belong to something else.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, ValueEnum};

use crate::nm::ApSecurity;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "lowercase")]
pub enum SecurityMode {
    /// Currently identical to `wpa2`: WPA2-PSK (CCMP). The name reserves the
    /// right to pick the strongest mode the adapter reliably supports once
    /// there is a trustworthy way to tell; nothing does that today.
    Auto,
    Wpa2,
    Wpa3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "lowercase")]
pub enum ThemeMode {
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "lowercase")]
pub enum LogFormat {
    Text,
    Json,
}

/// How a run ended, for the purposes of deciding how long to wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitKind {
    /// The device has a network — it already had one, or the portal got
    /// it one.
    Online,
    /// A portal session nobody completed, or a run that could not raise
    /// one at all.
    Unproductive,
    /// NetworkManager went away before the run could tell whether a
    /// portal was needed. Nothing was shown, so there is no display to
    /// give back; the next check comes at the online cadence.
    Undecided,
}

#[derive(Debug, Parser)]
#[command(
    name = "wifi-connect",
    version,
    about = "Raise an encrypted WiFi access point with a captive portal, and join the network the user chooses.",
    long_about = None,
)]
pub struct Cli {
    /// SSID of the setup access point, before the uniqueness suffix.
    ///
    /// See `--portal-ssid-suffix`: by default a few random characters are
    /// appended to this, so what a phone shows is `WiFi Connect-K3QM`.
    #[arg(short = 's', long, env = "PORTAL_SSID", default_value = "WiFi Connect")]
    pub portal_ssid: String,

    /// Random characters appended to `--portal-ssid`, or 0 to use it as-is.
    ///
    /// Defaults to on because the collision it prevents is silent and
    /// expensive: unbox five screens in one room and they all broadcast
    /// the same name. A phone shows one entry, joins whichever is
    /// loudest, and the installer sets up a device at random while
    /// reading the screen of another — and since each portal generates
    /// its own passphrase, four of the five will not accept the
    /// credentials displayed in front of them.
    ///
    /// Set 0 if the name is printed on a sticker or in a manual, and
    /// accept that two devices in earshot are indistinguishable.
    #[arg(long, env = "PORTAL_SSID_SUFFIX", default_value_t = 4)]
    pub portal_ssid_suffix: usize,

    /// WPA passphrase for the setup access point.
    ///
    /// Omit it and one is generated for this run and shown as a QR code.
    /// Upstream defaults to an *open* access point; we do not.
    #[arg(short = 'p', long, env = "PORTAL_PASSPHRASE")]
    pub portal_passphrase: Option<String>,

    /// Security for the setup access point.
    ///
    /// `auto` (the default) currently raises a WPA2-PSK/CCMP access point,
    /// exactly like `wpa2` — the mode every client and every target chipset
    /// handle. It is reserved for picking the best mode the adapter reliably
    /// supports; it does not probe the adapter or upgrade to WPA3 today.
    /// `wpa3` raises a WPA3-SAE access point; it is opt-in because AP-mode
    /// SAE on the brcmfmac radios in every Raspberry Pi is unreliable in
    /// practice (the AP comes up but clients fail to associate), so it is
    /// not safe as a default. There is no automatic SAE-to-WPA2 fallback:
    /// the AP cannot see a client's association failure, so a failed SAE
    /// association looks identical to a healthy AP with no clients yet.
    #[arg(long, env = "WIFI_CONNECT_PORTAL_SECURITY", default_value = "auto")]
    pub portal_security: SecurityMode,

    /// Raise the access point with NO encryption.
    ///
    /// Everything the user types then crosses the air in clear. Provided
    /// only for parity with upstream's default; it is not CRA-compliant.
    #[arg(
        long,
        env = "WIFI_CONNECT_INSECURE_OPEN_PORTAL",
        default_value_t = false
    )]
    pub insecure_open_portal: bool,

    /// Join enterprise (802.1X) networks WITHOUT verifying the RADIUS
    /// server's certificate.
    ///
    /// By default the server must chain to the host's system CA store, and
    /// to the server domain the user typed, when they typed one. A network
    /// whose RADIUS server uses a private CA will then fail to join; this
    /// restores the old accept-anything behaviour for it. Anyone in radio
    /// range can then impersonate the network and capture the user's
    /// MSCHAPv2 exchange, which cracks offline to their password hash.
    #[arg(long, env = "WIFI_CONNECT_INSECURE_EAP", default_value_t = false)]
    pub insecure_eap_skip_server_verification: bool,

    /// Gateway address of the setup network.
    ///
    /// The access point is always a /24 on this address, so it must be a
    /// host address of that /24 (not .0 or .255).
    #[arg(
        short = 'g',
        long,
        env = "PORTAL_GATEWAY",
        default_value = "192.168.42.1"
    )]
    pub portal_gateway: Ipv4Addr,

    /// DHCP range of the setup network, as `first,last`.
    ///
    /// Must lie inside the gateway's /24, excluding its .0 and .255 and the
    /// gateway itself; anything else is refused at startup.
    #[arg(
        short = 'd',
        long,
        env = "PORTAL_DHCP_RANGE",
        default_value = "192.168.42.2,192.168.42.254"
    )]
    pub portal_dhcp_range: String,

    /// Listening port of the portal web server.
    ///
    /// Captive-portal detection assumes port 80; changing this stops the
    /// sign-in sheet opening automatically.
    #[arg(short = 'o', long, env = "PORTAL_LISTENING_PORT", default_value_t = 80)]
    pub portal_listening_port: u16,

    /// WiFi interface to use. Auto-detected when omitted.
    #[arg(
        short = 'i',
        long,
        env = "WIFI_CONNECT_INTERFACE",
        alias = "portal-interface",
        visible_alias = "portal-interface"
    )]
    pub interface: Option<String>,

    /// Stand down after this many seconds IDLE. 0 disables it.
    ///
    /// Idle, not a session cap: the clock restarts whenever someone
    /// loads a page, lists networks or submits a join, so a portal
    /// being used is never taken away mid-session. Captive-portal
    /// probe endpoints do not count -- a phone left associated polls
    /// them by itself and would otherwise hold the portal open for as
    /// long as it is in range.
    ///
    /// What it is really protecting is the screen: an unattended
    /// device with nothing to join should go back to doing its job
    /// rather than showing a setup page forever.
    #[arg(short = 'a', long, env = "ACTIVITY_TIMEOUT", default_value_t = 0)]
    pub activity_timeout: u64,

    /// Serve the portal UI from this directory instead of the embedded copy.
    ///
    /// Replaces it wholesale: index.html and connecting.html must both be
    /// present and written for this portal (with its {{TOKENS}}; start from
    /// ui/dist), and /assets/ serves only this directory. Read once at
    /// startup; balena's React build is refused.
    #[arg(short = 'u', long, env = "UI_DIRECTORY")]
    pub ui_directory: Option<PathBuf>,

    /// Write the join QR code (SVG and a text form) into this directory.
    ///
    /// This is the primary way the generated passphrase reaches the user:
    /// the host application displays it on the device's screen.
    #[arg(long, env = "WIFI_CONNECT_QR_OUTPUT")]
    pub qr_output: Option<PathBuf>,

    /// Write the portal's state, as JSON, to this path.
    ///
    /// The machine-readable half of the same job `--qr-output` does by
    /// hand: the SSID actually on the air, the passphrase, the join
    /// payload and the portal's address, in one atomic write with a
    /// documented schema (see `portal_state`, and the README). Written
    /// once the run commits to raising the access point and removed when
    /// it ends, so its presence answers "is a portal up" without anyone
    /// probing a listener that is deliberately unreachable from
    /// elsewhere on the network.
    ///
    /// It carries the passphrase in plain text and is written 0640, like
    /// the QR files. Put it somewhere the host application can read and
    /// the network cannot.
    #[arg(long, env = "WIFI_CONNECT_STATE_FILE")]
    pub state_file: Option<PathBuf>,

    /// Write why this device cannot host a portal, as JSON, to this path.
    ///
    /// The counterpart to `--state-file` for the runs that never get that
    /// far: no WiFi device (exit 3), or one that cannot run as an access
    /// point, is not managed by NetworkManager, or is blocked (exit 4).
    /// Carries a stable `code` plus the interface and driver (see
    /// `host_status`, and the README). Left in place on exit, and removed
    /// by the next run that finds a radio able to host a portal.
    #[arg(long, env = "WIFI_CONNECT_STATUS_FILE")]
    pub status_file: Option<PathBuf>,

    /// Wait this many seconds before exiting once the device is online.
    /// 0 (the default) exits immediately.
    ///
    /// For platforms with no init system, where the container runtime's
    /// restart policy is the only scheduler available. Exiting the
    /// instant the device turns out to be online, under
    /// `restart: always`, is a container start every twenty seconds for
    /// the life of a healthy screen — 4,680 a day, measured on a Pi 5.
    /// Waiting here makes the same loop a periodic check at whatever
    /// cadence you choose.
    ///
    /// Leave it at 0 where something else owns the schedule, such as a
    /// systemd timer.
    #[arg(long, env = "WIFI_CONNECT_RECHECK_INTERVAL", default_value_t = 0)]
    pub recheck_interval: u64,

    /// Wait this many seconds before exiting after a portal session
    /// nobody completed, or a run that could not start one. Defaults to
    /// `--recheck-interval`.
    ///
    /// Separate because the two deserve different numbers. A screen
    /// that is online can be re-checked often and cheaply; a screen
    /// that just showed a setup page for fifteen minutes and was
    /// ignored should wait a good deal longer before taking the display
    /// again, or an unjoinable site never shows content.
    #[arg(long, env = "WIFI_CONNECT_RETRY_AFTER")]
    pub retry_after: Option<u64>,

    /// Never print the QR code to stdout. Wins over `--qr-stdout`.
    ///
    /// Under systemd or Docker, stdout is captured into the journal or the
    /// container log, and a scannable QR there is as good as the
    /// passphrase. By default it is only printed there when `--qr-output`
    /// is not set; see `--qr-stdout`.
    #[arg(long, env = "WIFI_CONNECT_NO_QR_STDOUT", default_value_t = false)]
    pub no_qr_stdout: bool,

    /// Print the QR code to stdout even when stdout is not a terminal and
    /// `--qr-output` is set.
    ///
    /// By default the QR goes to stdout when stdout is a terminal (a plain
    /// HDMI or serial console), or when `--qr-output` is not set and stdout
    /// is therefore the only place the passphrase is published. Otherwise
    /// stdout is a log — journald, `docker logs`, a fleet dashboard — and
    /// the QR stays out of it.
    #[arg(long, env = "WIFI_CONNECT_QR_STDOUT", default_value_t = false)]
    pub qr_stdout: bool,

    /// Also log the setup access point's passphrase as plain text.
    ///
    /// Off by default: logs travel further than the device's screen
    /// (journald, `docker logs`, a fleet manager's log shipping), and the
    /// passphrase is what gets you onto the setup network and so to the
    /// portal. Turn it on only when people who can read the logs are
    /// trusted to join, for instance on a bench where a scanner refuses
    /// the QR.
    #[arg(long, env = "WIFI_CONNECT_LOG_PASSPHRASE", default_value_t = false)]
    pub log_passphrase: bool,

    /// Raise the portal even when the device is already online.
    #[arg(long, env = "WIFI_CONNECT_FORCE", default_value_t = false)]
    pub force: bool,

    /// Seconds to let a saved network come up before showing the portal.
    ///
    /// Only applied when at least one WiFi profile is saved: a first-boot
    /// device has nothing to wait for.
    #[arg(long, env = "WIFI_CONNECT_WAIT_FOR_CONNECTION", default_value_t = 60)]
    pub wait_for_connection: u64,

    /// Seconds to allow for one join attempt.
    #[arg(long, env = "WIFI_CONNECT_CONNECTION_TIMEOUT", default_value_t = 45)]
    pub connection_timeout: u64,

    /// Product name shown in the portal.
    #[arg(long, env = "WIFI_CONNECT_BRAND_NAME", default_value = "WiFi Connect")]
    pub brand_name: String,

    /// Path to a stylesheet served at `/brand.css`, loaded after the
    /// portal's own CSS.
    ///
    /// Override the role tokens (`--color-accent` and friends) and nothing
    /// else; see `ui/dist/brand.example.css`. The primitives and the markup
    /// are deliberately not a public surface, so a rebrand that sticks to
    /// roles survives a layout change.
    #[arg(long, env = "WIFI_CONNECT_BRAND_CSS")]
    pub brand_css: Option<PathBuf>,

    /// Path to an image shown in place of the product name in the page
    /// header, served at `/brand-logo`.
    ///
    /// SVG, PNG, JPEG or WebP. `--brand-name` is still required: it is the
    /// image's alt text and the window title.
    #[arg(long, env = "WIFI_CONNECT_BRAND_LOGO")]
    pub brand_logo: Option<PathBuf>,

    /// Default theme when the viewer has expressed no preference.
    #[arg(long, env = "WIFI_CONNECT_DEFAULT_THEME", default_value = "system")]
    pub default_theme: ThemeMode,

    #[arg(long, env = "WIFI_CONNECT_LOG_FORMAT", default_value = "text")]
    pub log_format: LogFormat,

    /// Log level. `RUST_LOG` overrides this when set.
    #[arg(long, env = "WIFI_CONNECT_LOG_LEVEL", default_value = "info")]
    pub log_level: String,

    /// Turn off crash and error reporting to Sentry.
    ///
    /// On by default: panics and ERROR log lines are reported, with WARN
    /// lines as context. INFO and below, where `--log-passphrase` writes,
    /// are never sent.
    ///
    /// From the environment it takes any common spelling of a boolean
    /// (`1`/`0`, `yes`/`no`, `on`/`off`, `true`/`false`). An opt-out that
    /// rejected `=1` would stop the portal from starting, which is the one
    /// thing an opt-out must never do.
    #[arg(
        long,
        env = "WIFI_CONNECT_NO_SENTRY",
        default_value_t = false,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub no_sentry: bool,

    /// Sentry DSN to report to, for a fork or a self-hosted Sentry.
    #[arg(
        long,
        env = "WIFI_CONNECT_SENTRY_DSN",
        default_value = DEFAULT_SENTRY_DSN,
        hide_default_value = true
    )]
    pub sentry_dsn: String,
}

/// Where this project's own builds report.
///
/// A DSN is a write-only ingestion key, meant to ship inside the client.
pub const DEFAULT_SENTRY_DSN: &str = "https://17f0555cbe2177e241d875f8cdf998c3@sentry.srly.io/8";

/// A DHCP pool, parsed from `first,last`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhcpRange {
    pub first: Ipv4Addr,
    pub last: Ipv4Addr,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("--portal-dhcp-range must be `first,last`, for example 192.168.42.2,192.168.42.254")]
    DhcpRangeShape,
    #[error("--portal-dhcp-range start {first} is after its end {last}")]
    DhcpRangeInverted { first: Ipv4Addr, last: Ipv4Addr },
    #[error("the gateway {0} must not be inside the DHCP range, or it will be handed to a client")]
    GatewayInRange(Ipv4Addr),
    #[error(
        "--portal-gateway {0} is the network or broadcast address of its /24; use a host address such as x.y.z.1"
    )]
    GatewayNotHost(Ipv4Addr),
    #[error(
        "--portal-dhcp-range address {addr} is outside the gateway's subnet {network}/24; clients given it could not reach the portal"
    )]
    DhcpRangeOutsideSubnet { addr: Ipv4Addr, network: Ipv4Addr },
    #[error(
        "--portal-dhcp-range must not include {0}, the network or broadcast address of the gateway's /24"
    )]
    DhcpRangeIncludesReserved(Ipv4Addr),
    #[error("--portal-ssid must be 1 to 32 bytes, got {0}")]
    SsidLength(usize),
    #[error("--portal-passphrase: {0}")]
    Passphrase(String),
    #[error("--sentry-dsn: {0}")]
    SentryDsn(String),
}

/// The access point is always configured as a /24 on the gateway (the NM
/// `prefix`, the DHCP netmask and the advertised broadcast address all assume
/// it), so the pool has to live inside that /24 too.
const AP_PREFIX_MASK: u32 = 0xffff_ff00;

pub fn parse_dhcp_range(spec: &str, gateway: Ipv4Addr) -> Result<DhcpRange, ConfigError> {
    let (a, b) = spec.split_once(',').ok_or(ConfigError::DhcpRangeShape)?;
    let first: Ipv4Addr = a.trim().parse().map_err(|_| ConfigError::DhcpRangeShape)?;
    let last: Ipv4Addr = b.trim().parse().map_err(|_| ConfigError::DhcpRangeShape)?;

    let network = gateway.to_bits() & AP_PREFIX_MASK;
    let broadcast = network | !AP_PREFIX_MASK;
    let is_reserved = |ip: Ipv4Addr| ip.to_bits() == network || ip.to_bits() == broadcast;

    // A gateway on .0 or .255 gives the AP an address no client can use as a
    // router; NetworkManager would accept it and the portal would silently
    // never load.
    if is_reserved(gateway) {
        return Err(ConfigError::GatewayNotHost(gateway));
    }
    if first > last {
        return Err(ConfigError::DhcpRangeInverted { first, last });
    }
    // Outside the gateway's /24, a lease is unusable: the client is told
    // its netmask is 255.255.255.0 and the gateway is not on its link. This
    // check also bounds the pool at 254 addresses, so a typo such as
    // `1.0.0.0,192.168.41.255` is a startup error rather than a pool of
    // billions.
    for addr in [first, last] {
        if addr.to_bits() & AP_PREFIX_MASK != network {
            return Err(ConfigError::DhcpRangeOutsideSubnet {
                addr,
                network: Ipv4Addr::from_bits(network),
            });
        }
    }
    // Both ends are in the /24 and ordered, so only an end can be .0 or
    // .255. Handing either to a client gives it an address it cannot use.
    if let Some(addr) = [first, last].into_iter().find(|ip| is_reserved(*ip)) {
        return Err(ConfigError::DhcpRangeIncludesReserved(addr));
    }
    // Handing the gateway's own address to a client breaks the portal in a
    // way that is very hard to diagnose from the client side.
    if gateway >= first && gateway <= last {
        return Err(ConfigError::GatewayInRange(gateway));
    }
    Ok(DhcpRange { first, last })
}

impl Cli {
    /// Parse the command line and environment, including the upstream
    /// variables clap cannot attach to a flag that already has one.
    pub fn parse_with_legacy_env() -> Self {
        let mut cli = Self::parse();
        cli.apply_legacy_env(|name| std::env::var(name).ok());
        cli
    }

    /// Fill in from upstream's environment variables what neither a flag
    /// nor our own variable set.
    ///
    /// Upstream reads the interface from `PORTAL_INTERFACE`; ours is
    /// `WIFI_CONNECT_INTERFACE`, and clap takes one variable per argument.
    /// Without this, a balena compose file carried over unchanged would
    /// silently auto-detect the interface instead of using the one it
    /// names, which on a device with two radios is the wrong one.
    fn apply_legacy_env(&mut self, var: impl Fn(&str) -> Option<String>) {
        if self.interface.is_none() {
            self.interface = var("PORTAL_INTERFACE").filter(|v| !v.is_empty());
        }
    }

    /// The access point's security mode, as the settings builder wants it.
    ///
    /// `auto` and `wpa2` both map to WPA2-PSK; only an explicit `wpa3`
    /// selects SAE. See [`Cli::portal_security`] for why `auto` is not SAE.
    /// Nothing revisits this choice later: the value returned here is the
    /// one the access point is raised with.
    pub fn ap_security(&self) -> ApSecurity {
        match self.portal_security {
            SecurityMode::Wpa3 => ApSecurity::Wpa3Sae,
            SecurityMode::Auto | SecurityMode::Wpa2 => ApSecurity::Wpa2Psk,
        }
    }

    /// Whether the join QR goes to stdout, given whether stdout is a
    /// terminal and whether the `--qr-output` files were written.
    ///
    /// A non-terminal stdout is a log, and a QR in a log is as good as the
    /// passphrase, so it is only printed there when asked for or when it
    /// is the only way the passphrase reaches anyone — including when
    /// `--qr-output` is set but writing it failed.
    pub fn print_qr_to_stdout(&self, stdout_is_terminal: bool, wrote_qr_files: bool) -> bool {
        if self.no_qr_stdout {
            return false;
        }
        self.qr_stdout || stdout_is_terminal || !wrote_qr_files
    }

    pub fn activity_timeout(&self) -> Duration {
        Duration::from_secs(self.activity_timeout)
    }

    pub fn wait_for_connection(&self) -> Duration {
        Duration::from_secs(self.wait_for_connection)
    }

    pub fn connection_timeout(&self) -> Duration {
        Duration::from_secs(self.connection_timeout)
    }

    /// Validate everything that can be checked without touching the radio.
    pub fn validate(&self) -> Result<DhcpRange, ConfigError> {
        // Bytes, not characters: 802.11 caps the SSID element at 32 octets.
        // Measured WITH the suffix, which is what actually goes on the air:
        // a 30-byte prefix is fine alone and five bytes too long once four
        // random characters and a separator are appended, and finding that
        // out from the radio instead of from this check means a device that
        // looks configured and raises nothing.
        if self.portal_ssid.is_empty() {
            return Err(ConfigError::SsidLength(0));
        }
        let ssid_len = crate::ssid::suffixed_len(&self.portal_ssid, self.portal_ssid_suffix);
        if ssid_len > crate::ssid::MAX_BYTES {
            return Err(ConfigError::SsidLength(ssid_len));
        }
        if let Some(p) = &self.portal_passphrase {
            crate::passphrase::validate(p).map_err(|e| ConfigError::Passphrase(e.to_string()))?;
        }
        self.sentry_dsn()?;
        parse_dhcp_range(&self.portal_dhcp_range, self.portal_gateway)
    }

    /// The DSN to report to, or `None` when reporting is off.
    ///
    /// An empty `--sentry-dsn` also turns it off, which is what an
    /// integrator reaching for "unset the DSN" will try first.
    pub fn sentry_dsn(&self) -> Result<Option<sentry::types::Dsn>, ConfigError> {
        if self.no_sentry || self.sentry_dsn.is_empty() {
            return Ok(None);
        }
        self.sentry_dsn
            .parse()
            .map(Some)
            .map_err(|e: sentry::types::ParseDsnError| ConfigError::SentryDsn(e.to_string()))
    }

    /// How long to wait before exiting, given how the run ended.
    ///
    /// Pure so the policy can be read in one place and tested without a
    /// radio: every path through the daemon ends here, including the
    /// failures, and a path that forgot to wait is a container that
    /// spins.
    pub fn wait_before_exit(&self, outcome: ExitKind) -> Duration {
        let seconds = match outcome {
            ExitKind::Online | ExitKind::Undecided => self.recheck_interval,
            ExitKind::Unproductive => self.retry_after.unwrap_or(self.recheck_interval),
        };
        Duration::from_secs(seconds)
    }

    pub fn portal_url(&self) -> String {
        if self.portal_listening_port == 80 {
            format!("http://{}/", self.portal_gateway)
        } else {
            format!(
                "http://{}:{}/",
                self.portal_gateway, self.portal_listening_port
            )
        }
    }

    pub fn captive_portal_api_url(&self) -> String {
        format!("{}api/captive-portal", self.portal_url())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn cli(args: &[&str]) -> Cli {
        let mut full = vec!["wifi-connect"];
        full.extend_from_slice(args);
        Cli::parse_from(full)
    }

    #[test]
    fn the_cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    /// Upstream's flags are the migration contract.
    #[test]
    fn upstream_short_flags_still_work() {
        let c = cli(&[
            "-s",
            "My Setup",
            "-p",
            "hunter2hunter2",
            "-g",
            "10.0.0.1",
            "-d",
            "10.0.0.10,10.0.0.20",
            "-o",
            "8080",
            "-i",
            "wlan1",
            "-a",
            "600",
            "-u",
            "/srv/ui",
        ]);

        assert_eq!(c.portal_ssid, "My Setup");
        assert_eq!(c.portal_passphrase.as_deref(), Some("hunter2hunter2"));
        assert_eq!(c.portal_gateway, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(c.portal_listening_port, 8080);
        assert_eq!(c.interface.as_deref(), Some("wlan1"));
        assert_eq!(c.activity_timeout, 600);
        assert_eq!(
            c.ui_directory.as_deref(),
            Some(std::path::Path::new("/srv/ui"))
        );
        assert_eq!(
            c.validate().unwrap(),
            DhcpRange {
                first: Ipv4Addr::new(10, 0, 0, 10),
                last: Ipv4Addr::new(10, 0, 0, 20),
            },
            "a custom gateway with a pool in its /24 must stay valid"
        );
    }

    /// `--portal-interface` was upstream's name; it must keep working.
    #[test]
    fn the_legacy_interface_flag_is_still_accepted() {
        assert_eq!(
            cli(&["--portal-interface", "wlan2"]).interface.as_deref(),
            Some("wlan2")
        );
    }

    /// Upstream's `PORTAL_INTERFACE`, under our own variable and the flag.
    #[test]
    fn the_legacy_interface_variable_is_honoured_last() {
        let legacy = |name: &str| (name == "PORTAL_INTERFACE").then(|| "wlan3".to_string());

        let mut c = cli(&[]);
        c.apply_legacy_env(legacy);
        assert_eq!(c.interface.as_deref(), Some("wlan3"));

        let mut c = cli(&["-i", "wlan1"]);
        c.apply_legacy_env(legacy);
        assert_eq!(c.interface.as_deref(), Some("wlan1"), "the flag wins");

        let mut c = cli(&[]);
        c.apply_legacy_env(|_| Some(String::new()));
        assert_eq!(c.interface, None, "empty means unset, as for clap");
    }

    #[test]
    fn upstream_defaults_are_preserved() {
        let c = cli(&[]);
        assert_eq!(c.portal_ssid, "WiFi Connect");
        assert_eq!(c.portal_gateway, Ipv4Addr::new(192, 168, 42, 1));
        assert_eq!(c.portal_dhcp_range, "192.168.42.2,192.168.42.254");
        assert_eq!(c.portal_listening_port, 80);
        assert_eq!(c.activity_timeout, 0, "0 means no timeout, as upstream");
    }

    /// The passphrase must not reach the logs unless asked for.
    #[test]
    fn the_passphrase_is_not_logged_by_default() {
        assert!(!cli(&[]).log_passphrase);
        assert!(cli(&["--log-passphrase"]).log_passphrase);

        // Setting the variable for real would race the other tests (and
        // `set_var` is unsafe), so check the wiring instead.
        let cmd = Cli::command();
        let arg = cmd
            .get_arguments()
            .find(|a| a.get_id() == "log_passphrase")
            .unwrap();
        assert_eq!(
            arg.get_env().and_then(|e| e.to_str()),
            Some("WIFI_CONNECT_LOG_PASSPHRASE")
        );
    }

    /// With `--qr-output` set, stdout under systemd or Docker is a log the
    /// QR would leak into. Without it, stdout is the only channel left.
    #[test]
    fn the_stdout_qr_stays_out_of_logs_when_there_is_another_channel() {
        // No terminal (journald, docker logs).
        assert!(
            cli(&[]).print_qr_to_stdout(false, false),
            "the only channel"
        );
        assert!(!cli(&[]).print_qr_to_stdout(false, true), "QR files exist");
        assert!(cli(&["--qr-stdout"]).print_qr_to_stdout(false, true));

        // A real console is a screen, not a log.
        assert!(cli(&[]).print_qr_to_stdout(true, true));

        // --no-qr-stdout always wins, including over --qr-stdout.
        assert!(!cli(&["--no-qr-stdout"]).print_qr_to_stdout(true, false));
        assert!(!cli(&["--no-qr-stdout", "--qr-stdout"]).print_qr_to_stdout(true, false));
    }

    /// The one deliberate behavioural change from upstream, which the
    /// migration guide has to call out.
    #[test]
    fn the_access_point_is_encrypted_by_default() {
        let c = cli(&[]);
        assert!(
            !c.insecure_open_portal,
            "upstream defaults to an open AP; we must not"
        );
    }

    /// Skipping RADIUS server verification hands the user's credentials to
    /// any look-alike access point, so it must never be the default.
    #[test]
    fn enterprise_server_verification_is_on_by_default() {
        assert!(!cli(&[]).insecure_eap_skip_server_verification);
        assert!(
            cli(&["--insecure-eap-skip-server-verification"]).insecure_eap_skip_server_verification
        );
    }

    #[test]
    fn dhcp_range_parses() {
        let r = parse_dhcp_range(
            "192.168.42.2,192.168.42.254",
            Ipv4Addr::new(192, 168, 42, 1),
        )
        .unwrap();
        assert_eq!(r.first, Ipv4Addr::new(192, 168, 42, 2));
        assert_eq!(r.last, Ipv4Addr::new(192, 168, 42, 254));

        // Whitespace around the comma is forgiving.
        assert!(parse_dhcp_range(" 10.0.0.2 , 10.0.0.9 ", Ipv4Addr::new(10, 0, 0, 1)).is_ok());
    }

    #[test]
    fn a_malformed_dhcp_range_is_rejected() {
        let gw = Ipv4Addr::new(192, 168, 42, 1);
        for spec in ["192.168.42.2", "a,b", "192.168.42.2;192.168.42.9", ""] {
            assert_eq!(
                parse_dhcp_range(spec, gw).unwrap_err(),
                ConfigError::DhcpRangeShape,
                "accepted {spec:?}"
            );
        }
    }

    #[test]
    fn an_inverted_dhcp_range_is_rejected() {
        let err = parse_dhcp_range(
            "192.168.42.254,192.168.42.2",
            Ipv4Addr::new(192, 168, 42, 1),
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::DhcpRangeInverted { .. }));
    }

    /// Handing out the gateway's own address breaks the portal in a way
    /// that is almost impossible to diagnose from the client.
    #[test]
    fn a_gateway_inside_the_pool_is_rejected() {
        let err = parse_dhcp_range(
            "192.168.42.1,192.168.42.254",
            Ipv4Addr::new(192, 168, 42, 1),
        )
        .unwrap_err();
        assert_eq!(
            err,
            ConfigError::GatewayInRange(Ipv4Addr::new(192, 168, 42, 1))
        );
    }

    /// A pool outside the gateway's /24 hands out addresses from which the
    /// gateway (and so the portal) is unreachable, given the /24 netmask we
    /// advertise.
    #[test]
    fn a_dhcp_range_outside_the_gateway_subnet_is_rejected() {
        let gw = Ipv4Addr::new(192, 168, 42, 1);
        for (spec, bad) in [
            (
                "192.168.43.2,192.168.43.254",
                Ipv4Addr::new(192, 168, 43, 2),
            ),
            (
                "192.168.42.2,192.168.43.10",
                Ipv4Addr::new(192, 168, 43, 10),
            ),
            ("10.0.0.2,10.0.0.9", Ipv4Addr::new(10, 0, 0, 2)),
        ] {
            assert_eq!(
                parse_dhcp_range(spec, gw).unwrap_err(),
                ConfigError::DhcpRangeOutsideSubnet {
                    addr: bad,
                    network: Ipv4Addr::new(192, 168, 42, 0),
                },
                "accepted {spec:?}"
            );
        }
    }

    /// The typo the /24 rule exists to catch: before it, this range was
    /// accepted and the lease table tried to materialise every address in
    /// it, exhausting memory at startup.
    #[test]
    fn a_dhcp_range_spanning_most_of_the_address_space_is_rejected() {
        assert_eq!(
            parse_dhcp_range("1.0.0.0,192.168.41.255", Ipv4Addr::new(192, 168, 42, 1)).unwrap_err(),
            ConfigError::DhcpRangeOutsideSubnet {
                addr: Ipv4Addr::new(1, 0, 0, 0),
                network: Ipv4Addr::new(192, 168, 42, 0),
            }
        );
    }

    #[test]
    fn a_dhcp_range_including_the_network_or_broadcast_address_is_rejected() {
        let gw = Ipv4Addr::new(192, 168, 42, 1);
        assert_eq!(
            parse_dhcp_range(
                "192.168.42.0,192.168.42.0",
                Ipv4Addr::new(192, 168, 42, 200)
            )
            .unwrap_err(),
            ConfigError::DhcpRangeIncludesReserved(Ipv4Addr::new(192, 168, 42, 0))
        );
        assert_eq!(
            parse_dhcp_range("192.168.42.2,192.168.42.255", gw).unwrap_err(),
            ConfigError::DhcpRangeIncludesReserved(Ipv4Addr::new(192, 168, 42, 255))
        );
        // The network address with the gateway placed above the pool.
        assert_eq!(
            parse_dhcp_range(
                "192.168.42.0,192.168.42.100",
                Ipv4Addr::new(192, 168, 42, 254)
            )
            .unwrap_err(),
            ConfigError::DhcpRangeIncludesReserved(Ipv4Addr::new(192, 168, 42, 0))
        );
    }

    #[test]
    fn a_gateway_on_the_network_or_broadcast_address_is_rejected() {
        for gw in [
            Ipv4Addr::new(192, 168, 42, 0),
            Ipv4Addr::new(192, 168, 42, 255),
        ] {
            assert_eq!(
                parse_dhcp_range("192.168.42.2,192.168.42.254", gw).unwrap_err(),
                ConfigError::GatewayNotHost(gw),
                "accepted gateway {gw}"
            );
        }
    }

    /// The widest legal pool: every host address but the gateway's.
    #[test]
    fn the_default_range_and_a_full_host_range_still_parse() {
        assert!(cli(&[]).validate().is_ok(), "the default must be valid");
        let r = parse_dhcp_range("10.0.0.1,10.0.0.253", Ipv4Addr::new(10, 0, 0, 254)).unwrap();
        assert_eq!(r.first, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(r.last, Ipv4Addr::new(10, 0, 0, 253));
    }

    /// Nothing waits unless asked to: a deployment with a timer in
    /// front of it must keep exiting straight away, or the timer's next
    /// tick lands while the last run is still sitting there.
    #[test]
    fn waiting_before_exit_is_off_by_default() {
        let c = cli(&[]);

        assert_eq!(c.wait_before_exit(ExitKind::Online), Duration::ZERO);
        assert_eq!(c.wait_before_exit(ExitKind::Unproductive), Duration::ZERO);
    }

    /// The two endings deserve different numbers. A screen that is
    /// online can be re-checked cheaply and often; one that just showed
    /// a setup page for fifteen minutes and was ignored should wait
    /// longer before taking the display again.
    #[test]
    fn an_ignored_portal_waits_longer_than_a_healthy_screen() {
        let c = cli(&["--recheck-interval", "300", "--retry-after", "21600"]);

        assert_eq!(
            c.wait_before_exit(ExitKind::Online),
            Duration::from_secs(300)
        );
        assert_eq!(
            c.wait_before_exit(ExitKind::Unproductive),
            Duration::from_secs(21600)
        );
    }

    /// NetworkManager restarting mid-run says nothing about the site, and
    /// no portal held the display, so it must not cost the device the
    /// long wait: an offline screen would go without a portal for hours.
    #[test]
    fn losing_networkmanager_waits_like_a_healthy_screen() {
        let c = cli(&["--recheck-interval", "300", "--retry-after", "21600"]);

        assert_eq!(
            c.wait_before_exit(ExitKind::Undecided),
            Duration::from_secs(300)
        );
    }

    /// One number is enough for anyone who does not want to think about
    /// the distinction.
    #[test]
    fn the_retry_wait_falls_back_to_the_recheck_interval() {
        let c = cli(&["--recheck-interval", "300"]);

        assert_eq!(
            c.wait_before_exit(ExitKind::Unproductive),
            Duration::from_secs(300)
        );
    }

    /// The state file is opt-in: an integrator who does not ask for one
    /// must not find a passphrase written into their working directory.
    #[test]
    fn the_status_file_is_off_unless_a_path_is_given() {
        assert_eq!(cli(&[]).status_file, None);
        assert_eq!(
            cli(&["--status-file", "/data/hotspot/status.json"]).status_file,
            Some(PathBuf::from("/data/hotspot/status.json"))
        );
    }

    #[test]
    fn the_state_file_is_off_unless_a_path_is_given() {
        assert_eq!(cli(&[]).state_file, None);
        assert_eq!(
            cli(&["--state-file", "/data/hotspot/state.json"]).state_file,
            Some(std::path::PathBuf::from("/data/hotspot/state.json"))
        );
    }

    #[test]
    fn sentry_is_on_by_default_and_can_be_turned_off() {
        assert!(cli(&[]).sentry_dsn().unwrap().is_some());
        assert_eq!(cli(&["--no-sentry"]).sentry_dsn(), Ok(None));
        assert_eq!(cli(&["--sentry-dsn", ""]).sentry_dsn(), Ok(None));
        // Off wins over a DSN, so a fleet-wide opt-out cannot be undone by
        // a DSN set somewhere else.
        assert_eq!(
            cli(&["--no-sentry", "--sentry-dsn", "https://key@example.com/1"]).sentry_dsn(),
            Ok(None)
        );
    }

    /// `WIFI_CONNECT_NO_SENTRY=1` (or `yes`, `on`) must turn reporting
    /// off, not make clap reject the value and the portal exit with 2.
    /// The environment is what reaches this parser; the flag itself takes
    /// no value on the command line.
    #[test]
    fn no_sentry_accepts_any_common_boolean_spelling_from_the_environment() {
        use clap::FromArgMatches;
        // The flag's own value parser, fed through a copy of the command
        // where it takes its value on the command line, so the test does
        // not have to set process-wide environment variables.
        let parse = |raw: &str| {
            let matches = Cli::command()
                .mut_arg("no_sentry", |a| a.env(None).action(clap::ArgAction::Set))
                .try_get_matches_from(["wifi-connect", "--no-sentry", raw])?;
            Cli::from_arg_matches(&matches).map(|c| c.no_sentry)
        };
        for on in ["1", "true", "TRUE", "yes", "y", "on"] {
            assert_eq!(parse(on).ok(), Some(true), "{on}");
        }
        for off in ["0", "false", "no", "n", "off"] {
            assert_eq!(parse(off).ok(), Some(false), "{off}");
        }
        assert!(parse("maybe").is_err());
    }

    #[test]
    fn a_malformed_sentry_dsn_is_rejected_at_startup() {
        let c = cli(&["--sentry-dsn", "not a dsn"]);
        assert!(matches!(c.sentry_dsn(), Err(ConfigError::SentryDsn(_))));
        assert!(matches!(c.validate(), Err(ConfigError::SentryDsn(_))));
        assert_eq!(
            cli(&["--sentry-dsn", "https://key@example.com/1"])
                .sentry_dsn()
                .unwrap()
                .map(|d| d.host().to_string()),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn ssid_length_is_enforced_in_bytes_not_characters() {
        let mut c = cli(&[]);

        c.portal_ssid = String::new();
        assert_eq!(c.validate().unwrap_err(), ConfigError::SsidLength(0));

        // 32 bytes is the limit; these emoji are 4 bytes each.
        c.portal_ssid_suffix = 0;
        c.portal_ssid = "\u{1F600}".repeat(8);
        assert!(c.validate().is_ok(), "32 bytes should be accepted");

        c.portal_ssid = "\u{1F600}".repeat(9);
        assert_eq!(c.validate().unwrap_err(), ConfigError::SsidLength(36));
    }

    /// The limit is on what goes on the air, not on what was configured.
    ///
    /// A prefix that fits alone and not once the suffix is appended has to
    /// fail here, at startup, with the real number in the message. Finding
    /// it out from the radio instead means a device that looks configured
    /// and raises no access point.
    #[test]
    fn the_ssid_limit_counts_the_suffix() {
        let mut c = cli(&[]);
        c.portal_ssid = "a".repeat(32);
        c.portal_ssid_suffix = 0;
        assert!(c.validate().is_ok(), "32 bytes alone is the limit");

        c.portal_ssid_suffix = 4;
        // 32 + separator + 4.
        assert_eq!(c.validate().unwrap_err(), ConfigError::SsidLength(37));

        c.portal_ssid = "a".repeat(27);
        assert!(c.validate().is_ok(), "27 + 1 + 4 is exactly 32");
    }

    #[test]
    fn a_short_operator_passphrase_is_rejected_at_startup() {
        let mut c = cli(&[]);
        c.portal_passphrase = Some("short".into());
        assert!(matches!(
            c.validate().unwrap_err(),
            ConfigError::Passphrase(_)
        ));
    }

    #[test]
    fn urls_omit_the_default_port_but_keep_a_custom_one() {
        let c = cli(&[]);
        assert_eq!(c.portal_url(), "http://192.168.42.1/");
        assert_eq!(
            c.captive_portal_api_url(),
            "http://192.168.42.1/api/captive-portal"
        );

        let c = cli(&["-o", "8080", "-g", "10.0.0.1"]);
        assert_eq!(c.portal_url(), "http://10.0.0.1:8080/");
    }

    #[test]
    fn security_modes_map_to_the_settings_builder() {
        assert_eq!(
            cli(&["--portal-security", "wpa3"]).ap_security(),
            ApSecurity::Wpa3Sae
        );
        assert_eq!(
            cli(&["--portal-security", "wpa2"]).ap_security(),
            ApSecurity::Wpa2Psk
        );
        // auto is WPA2-PSK, full stop. Nothing upgrades it once the adapter
        // is known: AP-mode SAE on brcmfmac (every Raspberry Pi with
        // built-in Wi-Fi) comes up but clients fail to associate, and the AP
        // cannot observe that failure, so there is no safe signal to upgrade
        // on. If auto ever learns to pick SAE, this assertion is the one
        // that must change, deliberately.
        assert_eq!(
            cli(&["--portal-security", "auto"]).ap_security(),
            ApSecurity::Wpa2Psk
        );
    }

    #[test]
    fn durations_come_from_the_second_valued_flags() {
        let c = cli(&[
            "-a",
            "600",
            "--connection-timeout",
            "30",
            "--wait-for-connection",
            "15",
        ]);
        assert_eq!(c.activity_timeout(), Duration::from_secs(600));
        assert_eq!(c.connection_timeout(), Duration::from_secs(30));
        assert_eq!(c.wait_for_connection(), Duration::from_secs(15));
    }
}
