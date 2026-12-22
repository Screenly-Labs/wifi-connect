//! wifi-connect: raise an encrypted WiFi access point with a captive
//! portal, and join the network the user chooses.
//!
//! The whole flow lives in this process. In particular the connectivity
//! probe, the retry loop and the timeout are *not* delegated to a shell
//! wrapper: the integration this replaces did exactly that, and because its
//! wrapper ran `wget` under `set -euo pipefail` the failing probe aborted
//! the script before the test that was meant to detect it. The
//! captive-portal branch was unreachable for three years and nobody noticed.

#![forbid(unsafe_code)]

mod app;
mod cli;
mod dhcp;
mod dns;
mod http;
mod nm;
mod passphrase;
mod portal_state;
mod private_file;
mod qr;
mod secret;
mod sockets;
mod ssid;
mod state;
mod static_ip;
mod telemetry;

use std::io::IsTerminal;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::ExitCode;

use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

use cli::{Cli, LogFormat};
use nm::nmrs_impl::{EapServerCheck, NmrsControl};
use secret::Secret;
use ssid::Ssid;

fn init_logging(args: &Cli) {
    // RUST_LOG wins when set, so an operator can turn on nmrs's own tracing
    // (`RUST_LOG=nmrs=debug`) without touching our flags. nmrs logs through
    // `log`, which tracing-subscriber's tracing-log feature bridges for us —
    // genuinely valuable on hardware that misbehaves.
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(args.log_level.clone()));

    let fmt = tracing_subscriber::fmt::layer()
        // Colour escapes in journald or a balena log stream are noise.
        .with_ansi(std::io::stdout().is_terminal());
    let fmt = match args.log_format {
        LogFormat::Json => fmt.json().boxed(),
        LogFormat::Text => fmt.boxed(),
    };

    // The filter applies to both layers: what is not logged is not
    // reported either.
    tracing_subscriber::registry()
        .with(filter)
        .with(fmt)
        .with(telemetry::layer())
        .init();
}

/// Publish the join QR: to disk for the host application to display, and to
/// stdout for a plain console.
///
/// This is the primary way the generated passphrase reaches the user. It is
/// rendered locally because it is what gets you *onto* the network — it
/// cannot be served over that network.
///
/// The returned guard removes the files again when it is dropped, so the
/// passphrase does not outlive the access point it belongs to. Hold it for
/// as long as the run.
fn publish_qr(args: &Cli, ssid: &Ssid, passphrase: Option<&Secret>) -> qr::QrFiles {
    let mut qr_files = qr::QrFiles::new();

    let Some(passphrase) = passphrase else {
        warn!(
            "the access point is OPEN: everything typed into the portal crosses \
             the air in clear"
        );
        return qr_files;
    };

    let payload = qr::wifi_payload(ssid, passphrase, false);
    let code = match qr::JoinQr::encode(&payload) {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "could not encode the join QR code");
            return qr_files;
        }
    };

    if let Some(dir) = &args.qr_output {
        // Both files carry the passphrase (the .txt in plain text), so they
        // are written like a credential: not world-readable, and never
        // through a symlink planted at the target. See private_file.
        if let Err(e) = private_file::create_dir(dir) {
            error!(error = %e, path = %dir.display(), "could not create the QR output directory");
        } else {
            let svg = dir.join(qr::SVG_FILE);
            match private_file::write(&svg, code.to_svg(512).as_bytes()) {
                Ok(()) => {
                    info!(path = %svg.display(), "wrote the join QR code");
                    qr_files.published(svg);
                }
                Err(e) => error!(error = %e, path = %svg.display(), "could not write the QR code"),
            }
            // The raw payload too, so a host application can render the
            // code itself at whatever size its screen wants.
            let txt = dir.join(qr::TXT_FILE);
            match private_file::write(&txt, payload.as_bytes()) {
                Ok(()) => qr_files.published(txt),
                Err(e) => {
                    error!(error = %e, path = %txt.display(), "could not write the QR payload")
                }
            }
        }
    }

    let wrote_qr_files = !qr_files.is_empty();
    let to_stdout = args.print_qr_to_stdout(std::io::stdout().is_terminal(), wrote_qr_files);
    if to_stdout {
        // Printed, not logged: a log formatter would mangle the block
        // characters and a journald line-wrap would make it unscannable.
        println!();
        println!("Scan to join \"{ssid}\":");
        println!();
        print!("{}", code.to_unicode());
        println!();
    } else if !args.no_qr_stdout {
        info!(
            "not printing the join QR to stdout: it is not a terminal, so it is \
             probably a log, and the --qr-output files already publish it \
             (pass --qr-stdout to print it anyway)"
        );
    }

    // The passphrase stays out of the logs unless the operator opts in.
    // Logs travel further than the screen — journald, `docker logs`, a
    // fleet manager's log shipping — and the passphrase is what gets you
    // onto the setup network and therefore to the portal. An explicit flag
    // rather than DEBUG level, because raising the log level is what you do
    // to troubleshoot a misbehaving radio, and that should not quietly
    // start shipping a credential.
    if args.log_passphrase {
        info!(
            ssid = %ssid,
            passphrase = %passphrase.expose(),
            "setup access point credentials"
        );
    } else {
        info!(
            ssid = %ssid,
            qr_output = args.qr_output.as_ref().map(|d| d.display().to_string()),
            "the setup access point's passphrase is in the join QR \
             (pass --log-passphrase to also log it)"
        );
        if !wrote_qr_files && !to_stdout {
            warn!(
                "the setup passphrase is not published anywhere: set --qr-output, \
                 drop --no-qr-stdout, or pass --log-passphrase"
            );
        }
    }

    qr_files
}

/// Make sure --qr-output is usable, and clear QR files a previous run left.
///
/// Runs before preflight on every start, so a directory that cannot be
/// created is reported even on the runs that never raise a portal. Writes
/// nothing when the directory exists: the QR itself is published only
/// once a portal is needed.
///
/// A run that is killed (SIGKILL, power loss) never drops its `QrFiles`
/// guard, so its passphrase would otherwise stay on disk until the next
/// portal overwrote it. Removing it here keeps it to that one run.
fn check_qr_output(args: &Cli) {
    let Some(dir) = &args.qr_output else {
        return;
    };
    if let Err(e) = private_file::create_dir(dir) {
        error!(error = %e, path = %dir.display(), "could not create the QR output directory");
        return;
    }
    qr::remove_stale(dir);
}

/// The /24 broadcast address for a gateway.
fn broadcast_for(gateway: Ipv4Addr) -> Ipv4Addr {
    let o = gateway.octets();
    Ipv4Addr::new(o[0], o[1], o[2], 255)
}

async fn run(args: Cli, dhcp_range: cli::DhcpRange) -> ExitCode {
    // The files the portal serves are read here, with the flags, and not
    // after preflight decides whether a portal is needed: on a device that
    // is already online preflight exits 0, so a typo checked any later
    // would pass every boot on the bench and surface only in the field, on
    // the day the WiFi goes and the portal it breaks is the way back.
    //
    // Read eagerly. A mistyped --brand-css is reported here,
    // Loudly, with the path in the message, rather than quietly serving
    // an unbranded page that looks like the flag was ignored -- but NOT
    // fatally. These are cosmetics, and the page they decorate is the
    // only way a stranded device gets back onto a network. Refusing to
    // start over a missing stylesheet would mean an integrator that
    // stages its branding on a shared volume races its own portal: the
    // file arrives a second late and the device stays offline until
    // someone drives to it.
    //
    // An operator who passed the flag still finds out, at WARN, on the
    // first line that matters.
    let brand_css = match &args.brand_css {
        None => None,
        Some(path) => match std::fs::read_to_string(path) {
            Ok(css) => Some(std::sync::Arc::from(css.as_str())),
            Err(e) => {
                warn!(
                    error = %e,
                    path = %path.display(),
                    "could not read --brand-css; serving the portal unbranded"
                );
                None
            }
        },
    };

    let brand_logo = match &args.brand_logo {
        None => None,
        Some(path) => match read_brand_logo(path) {
            Ok(logo) => Some(logo),
            Err(e) => {
                warn!(
                    error = %e,
                    path = %path.display(),
                    "could not read --brand-logo; serving the portal without it"
                );
                None
            }
        },
    };

    // Read eagerly and whole, like --brand-css: a missing directory or
    // template stops the portal here with the path in the message.
    let ui = match &args.ui_directory {
        None => None,
        Some(path) => match http::assets::UiDirectory::load(path) {
            Ok(ui) => {
                info!(path = %path.display(), "serving the portal UI from --ui-directory");
                // A template from an older release still works, but whatever
                // a missing token carried (the --brand-css link, the
                // --brand-logo heading, the --default-theme attribute) is
                // silently absent. Say so, rather than let those flags look
                // broken.
                let missing = ui.missing_tokens();
                if !missing.is_empty() {
                    warn!(
                        path = %path.display(),
                        missing = %missing.join(", "),
                        "--ui-directory templates lack tokens the built-in pages use; \
                         the features they carry will not appear (compare with ui/dist)"
                    );
                }
                // The policy allows these templates' inline blocks by hash,
                // taken here from the template bytes. A block the browser
                // will refuse is otherwise reported only in its console.
                let blocked = ui.unhashed_inline_blocks();
                if !blocked.is_empty() {
                    warn!(
                        path = %path.display(),
                        blocked = %blocked.join(", "),
                        "--ui-directory templates have inline script or style the \
                         Content-Security-Policy will block: keep template tokens out of \
                         <script>/<style> bodies, use bare <script> and <style> tags \
                         for inline code, or move it to a file under /assets/"
                    );
                }
                Some(std::sync::Arc::new(ui))
            }
            Err(e) => {
                error!(error = %e, path = %path.display(), "could not read --ui-directory");
                return ExitCode::from(2);
            }
        },
    };

    // Generated once per RUN, not per activation. A failed join re-raises
    // the access point, and the user's phone only reassociates
    // automatically if the SSID and passphrase are byte-identical to the
    // ones it already stored.
    let passphrase = if args.insecure_open_portal {
        None
    } else {
        Some(
            args.portal_passphrase
                .clone()
                .map(Secret::new)
                .unwrap_or_else(passphrase::generate),
        )
    };
    // Before it goes anywhere near NetworkManager, whose errors can echo it.
    if let Some(p) = &passphrase {
        telemetry::redact(p);
    }

    // The one place the configured name becomes the name on the air. Built
    // once per run and passed on from here, so the access point, the QR
    // payload, the logs and anything an integrator renders all agree —
    // generating it twice would put two different names in front of one
    // user.
    let portal_ssid = ssid::with_random_suffix(&args.portal_ssid, args.portal_ssid_suffix);
    let ssid = Ssid::from(portal_ssid.as_str());
    // A --qr-output that cannot be used is reported here, on every run,
    // for the reason the branding files are read early: otherwise it
    // surfaces only on the day the portal is needed. The QR itself is not
    // written until preflight has decided a portal is needed -- see below.
    check_qr_output(&args);

    let eap_server_check = if args.insecure_eap_skip_server_verification {
        warn!(
            "enterprise WiFi server verification is OFF: any access point \
             copying the network's name can capture the user's credentials"
        );
        EapServerCheck::Insecure
    } else {
        EapServerCheck::SystemCa
    };

    let nm = match NmrsControl::connect(eap_server_check).await {
        Ok(nm) => nm,
        Err(e) => {
            // One failure, one line: the hint rides along as a field. As a
            // second `error!` it became a second Sentry event, and so a
            // second issue, for every device that could not reach the bus.
            error!(hint = DBUS_ADDRESS_HINT, "{e}");
            return ExitCode::from(5);
        }
    };

    let run_config = app::RunConfig {
        ap: nm::ApConfig {
            ssid: ssid.clone(),
            passphrase: passphrase.clone(),
            security: args.ap_security(),
            gateway: args.portal_gateway,
            prefix: 24,
            channel: None,
        },
        interface: args.interface.clone(),
        autoconnect_budget: args.wait_for_connection(),
        join_budget: args.connection_timeout(),
        activity_timeout: args.activity_timeout(),
        force: args.force,
        settle_budget: app::SETTLE_BUDGET,
        online_recheck: app::ONLINE_RECHECK_INTERVAL,
    };

    // Decide whether the portal is needed at all before binding a socket.
    let device = match app::preflight(&nm, &run_config).await {
        Ok(None) => {
            // Preflight found a radio able to host a portal before it
            // found the device online, so any earlier "cannot" is stale.
            clear_unavailable(&args);
            wait_before_exit(
                (),
                args.wait_before_exit(cli::ExitKind::Online),
                "already online",
            )
            .await;
            return ExitCode::from(0);
        }
        Ok(Some(d)) => {
            clear_unavailable(&args);
            d
        }
        Err(e) => {
            // NetworkManager leaving the bus (a restart, usually) means we
            // never found out whether a portal was needed. Checking again
            // after --retry-after would leave an offline screen without a
            // portal for hours over a blip of a few seconds.
            let (kind, reason) = if matches!(e, nm::NetworkError::Unreachable(_)) {
                (cli::ExitKind::Undecided, "NetworkManager went away")
            } else {
                (cli::ExitKind::Unproductive, "the portal could not start")
            };
            let result = Err(e);
            let code = app::report(&result) as u8;
            if let Err(e) = &result {
                publish_unavailable(&args, e, code);
            }
            wait_before_exit((), args.wait_before_exit(kind), reason).await;
            return ExitCode::from(code);
        }
    };

    // Published only now that preflight has committed to a portal. As a
    // schedule (`restart: always` plus --recheck-interval) this binary
    // runs every few minutes on a device that is almost always online;
    // writing the QR before preflight put a fresh passphrase on disk and
    // unlinked it again on every one of those runs, for an access point
    // that never went up -- around a thousand writes a day to an SD card.
    //
    // Dropping the guard removes the files, so the passphrase does not
    // outlive the access point. Every exit from here hands it to
    // `wait_before_exit`, which drops it *before* waiting: with
    // --recheck-interval or --retry-after set, the wait is most of the
    // process's life.
    let qr_files = publish_qr(&args, &ssid, passphrase.as_ref());

    // The portal is going to come up: preflight said so, and the file is
    // written here rather than beside the QR so that a consumer can treat
    // `portal_active: true` as "a portal run is live". The guard removes it again
    // on every exit from here down, including the error paths.
    let state_file = args
        .state_file
        .as_ref()
        .and_then(|path| {
            portal_state::PortalState::new(
                &ssid,
                passphrase.as_ref(),
                args.portal_url(),
                args.portal_gateway,
                // The device preflight actually resolved, not the flag:
                // with --portal-interface unset this is the auto-detected
                // radio, and a consumer disambiguating addresses needs the
                // real name.
                &device.interface,
                args.portal_listening_port,
            )
            .publish(path)
        })
        .map(std::sync::Arc::new);

    let branding = state::Branding {
        css: brand_css,
        logo: brand_logo,
        ui,
        theme: args.default_theme,
        ..state::Branding::new(args.brand_name.clone())
    };
    let (mut shared, joins) = state::Shared::new(args.portal_url(), branding);
    shared.eap_server_verified = !args.insecure_eap_skip_server_verification;
    let cancel = CancellationToken::new();

    // DHCP, DNS and HTTP. All three are pinned to the access-point interface
    // with SO_BINDTODEVICE; DNS and HTTP additionally bind the gateway
    // address. The pin is what keeps them off every other interface on this
    // device, which matters when the box also has a live ethernet link to a
    // customer LAN: the gateway address alone would not, because Linux
    // accepts a packet for any local address on any interface, so a LAN host
    // with a static route via our ethernet address could otherwise reach the
    // portal (and its unauthenticated POST /connect).
    let servers = {
        let cancel = cancel.clone();
        let gateway = args.portal_gateway;
        let interface = device.interface.clone();
        let api_url = args.captive_portal_api_url();
        let port = args.portal_listening_port;
        let shared = shared.clone();

        tokio::spawn(async move {
            // Not before the access point is up. DNS and HTTP bind the
            // gateway address, which only exists once NetworkManager has
            // activated the AP — after the scan and the activation, which
            // on a slow radio together outlast the bind retry budget.
            // Starting the clock here instead failed the portal with
            // EADDRNOTAVAIL and crash-looped the daemon.
            tokio::select! {
                () = cancel.cancelled() => return None,
                () = shared.ap_raised() => {}
            }

            let leases = dhcp::lease::Leases::new(dhcp_range.first, dhcp_range.last);
            let dhcp_cfg = dhcp::reply::ServerConfig {
                gateway,
                netmask: Ipv4Addr::new(255, 255, 255, 0),
                broadcast: broadcast_for(gateway),
                captive_portal_api_url: api_url,
            };

            let dhcp = dhcp::serve(&interface, 67, dhcp_cfg, leases, cancel.clone());
            let dns = dns::serve(&interface, gateway, 53, cancel.clone());
            let portal = http::serve(
                &interface,
                SocketAddr::from((gateway, port)),
                shared,
                cancel.clone(),
            );

            // Any one of the three failing makes the portal useless. Cancel
            // the run so the access point comes back down and the exit code
            // reflects the failure, rather than limping on with the AP up
            // and a page nobody can reach. The common cause is port 80
            // already held on the host (e.g. the Anthias server container).
            let failed: Option<&'static str> = tokio::select! {
                r = dhcp => r.err().map(|e| { error!(error = %e, "the DHCP server stopped"); "DHCP" }),
                r = dns => r.err().map(|e| { error!(error = %e, "the DNS server stopped"); "DNS" }),
                r = portal => r.err().map(|e| { error!(error = %e, "the portal stopped"); "portal" }),
            };
            if failed.is_some() {
                cancel.cancel();
            }
            failed
        })
    };

    // balena sends SIGTERM on every update, and leaving the radio in AP
    // mode would strand the device.
    let signals = {
        let cancel = cancel.clone();
        tokio::spawn(async move {
            let mut term =
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    Ok(s) => s,
                    Err(e) => {
                        warn!(error = %e, "could not install the SIGTERM handler");
                        return;
                    }
                };
            tokio::select! {
                _ = tokio::signal::ctrl_c() => info!("interrupted"),
                _ = term.recv() => info!("terminated"),
            }
            cancel.cancel();
        })
    };

    // Refresh the state file's heartbeat for as long as the portal is
    // up. A consumer treats a file that has stopped beating as a portal
    // that has stopped running, which is the only thing that catches a
    // process killed too hard to remove its own file — NetworkManager
    // keeps the access point raised in that case, so the radio looks
    // healthy from outside.
    let heartbeat = state_file.as_ref().map(|file| {
        let cancel = cancel.clone();
        let file = std::sync::Arc::clone(file);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(portal_state::HEARTBEAT_INTERVAL);
            // The first tick is immediate and the file was just written.
            ticker.tick().await;
            loop {
                tokio::select! {
                    () = cancel.cancelled() => return,
                    _ = ticker.tick() => file.beat(),
                }
            }
        })
    });

    let result = app::run_portal(&nm, &device, &run_config, &shared, joins, cancel.clone()).await;

    cancel.cancel();
    signals.abort();
    // Before the guard below removes the file: a beat racing the
    // removal would recreate it and leave a dead portal looking live.
    // Awaited, not just aborted: the task holds its own reference to the
    // state file, and the file is only removed when the last one goes.
    if let Some(heartbeat) = heartbeat {
        heartbeat.abort();
        let _ = heartbeat.await;
    }
    let server_failure = servers.await.ok().flatten();

    // If a support server died, the portal was never reachable. Unless the
    // join had already succeeded, report that rather than the generic
    // Cancelled outcome the dead server's cancel() produced — otherwise a
    // port-80 collision exits as if the AP did its job.
    let result = match (&result, server_failure) {
        (Ok(app::Outcome::Online | app::Outcome::CameOnline), _) => result,
        (_, Some(what)) => Err(nm::NetworkError::PortalUnavailable(what.to_string())),
        _ => result,
    };

    let code = app::report(&result) as u8;

    // A session that got the device online is the good ending and is
    // re-checked on the online cadence. Anything else held the display
    // for a quarter of an hour and achieved nothing, and should wait
    // longer before taking it again.
    let kind = match &result {
        Ok(app::Outcome::Online | app::Outcome::CameOnline) => cli::ExitKind::Online,
        _ => cli::ExitKind::Unproductive,
    };
    // The state file goes first, then the QR: a consumer that shows the
    // QR while `state.json` says a portal is live never sees one without
    // the other.
    wait_before_exit(
        (state_file, qr_files),
        args.wait_before_exit(kind),
        "the portal session ended",
    )
    .await;

    ExitCode::from(code)
}

/// Tell the host application why no portal is possible, when preflight
/// ended on a fact about the hardware: `state.json` with
/// `portal_active: false` and the reason. Other failures leave the file as
/// it was, because they say nothing about whether the radio could host a
/// portal.
fn publish_unavailable(args: &Cli, e: &nm::NetworkError, code: u8) {
    if let Some(path) = &args.state_file
        && let Some(state) = portal_state::UnavailableState::from_error(e, code)
    {
        state.publish(path);
    }
}

/// Preflight found a radio that can host a portal: an earlier run's
/// "unavailable" no longer holds. Whatever this run publishes next, if
/// anything, replaces it.
fn clear_unavailable(args: &Cli) {
    if let Some(path) = &args.state_file {
        portal_state::clear(path);
    }
}

/// Wait before exiting, so that a restart policy can be a schedule.
///
/// On a platform with no init system the container runtime is the only
/// scheduler there is, and its restart policy has no notion of "in five
/// minutes" — it restarts as soon as the process is gone. A daemon that
/// exits the instant it finds the device online therefore spins:
/// measured on a wired Pi 5 under `restart: always`, a container start
/// every eighteen seconds, 4,680 a day, for the life of a healthy
/// screen.
///
/// Waiting here turns the same loop into a periodic check. The exit is
/// still a clean one — it just happens later.
///
/// SIGTERM cuts the wait short, because a release apply or a reboot
/// should not have to wait out a six-hour retry window.
///
/// `release` is everything the run published that must not outlive it —
/// the QR files, the portal state file — and is dropped before the wait
/// starts, not when the process finally exits. Taking it by value is what
/// makes every exit path hand it over.
async fn wait_before_exit<R>(release: R, duration: std::time::Duration, why: &str) {
    drop(release);

    if duration.is_zero() {
        return;
    }

    info!(
        seconds = duration.as_secs(),
        reason = why,
        "waiting before exit, so a restart policy can act as a schedule"
    );

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    tokio::select! {
        () = tokio::time::sleep(duration) => {}
        _ = tokio::signal::ctrl_c() => info!("interrupted while waiting"),
        _ = async {
            match term.as_mut() {
                Some(signal) => {
                    signal.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        } => info!("terminated while waiting"),
    }
}

/// The largest logo worth serving over a setup hotspot.
///
/// Generous for an SVG or a sensibly exported PNG, and small enough that
/// a wrong path — someone's 4 MB press-kit render — is caught at boot
/// rather than making the one page a stranded device can show slow to
/// load on a phone that has just joined an access point.
const BRAND_LOGO_MAX_BYTES: u64 = 256 * 1024;

/// Read `--brand-logo` and decide what to serve it as.
///
/// The content type comes from the extension rather than sniffing the
/// bytes: the file is operator-supplied, the set we accept is four
/// formats, and a wrong extension is a mistake worth reporting at boot
/// instead of quietly serving a PNG labelled as an SVG.
fn read_brand_logo(path: &std::path::Path) -> std::io::Result<state::BrandLogo> {
    use std::io::{Error, ErrorKind};

    let content_type = match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        other => {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "unsupported logo format {:?}; use svg, png, jpeg or webp",
                    other.unwrap_or("(none)")
                ),
            ));
        }
    };

    let size = std::fs::metadata(path)?.len();
    if size > BRAND_LOGO_MAX_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!("logo is {size} bytes; the limit is {BRAND_LOGO_MAX_BYTES}"),
        ));
    }

    Ok(state::BrandLogo {
        bytes: std::fs::read(path)?.into(),
        content_type,
    })
}

/// How to point this process at NetworkManager, logged with the error when
/// it cannot.
const DBUS_ADDRESS_HINT: &str = "the bus address comes from $DBUS_SYSTEM_BUS_ADDRESS, \
     defaulting to /var/run/dbus/system_bus_socket. In a balena container set the \
     io.balena.features.dbus label and point it at \
     unix:path=/host/run/dbus/system_bus_socket. Under plain Docker, bind-mount \
     the host's /run/dbus/system_bus_socket into the container and point it at \
     unix:path=/run/dbus/system_bus_socket.";

fn main() -> ExitCode {
    let args = Cli::parse_with_legacy_env();
    init_logging(&args);

    let dhcp_range = match args.validate() {
        Ok(r) => r,
        Err(e) => {
            error!("{e}");
            return ExitCode::from(2);
        }
    };

    // Before the runtime, so that every thread it starts inherits the
    // client. Dropped at the end of main, which is what flushes an error
    // reported on the way out.
    let sentry_guard = telemetry::init(&args);
    if sentry_guard.is_none() {
        info!("error reporting is off");
    }

    // current_thread: there is no CPU work in this program, and one thread
    // keeps resident memory down on a Pi Zero-class board.
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            error!(error = %e, "could not start the async runtime");
            return ExitCode::from(1);
        }
    };
    runtime.block_on(run(args, dhcp_range))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broadcast_is_derived_from_the_gateway() {
        assert_eq!(
            broadcast_for(Ipv4Addr::new(192, 168, 42, 1)),
            Ipv4Addr::new(192, 168, 42, 255)
        );
        assert_eq!(
            broadcast_for(Ipv4Addr::new(10, 0, 0, 1)),
            Ipv4Addr::new(10, 0, 0, 255)
        );
    }

    /// With --recheck-interval or --retry-after set, the wait is most of
    /// the process's life. The passphrase files used to be removed only
    /// when `run()` returned, after it, so they sat on disk for the whole
    /// wait and the next run rewrote them: on disk nearly all the time.
    #[tokio::test(start_paused = true)]
    async fn the_qr_files_are_gone_before_the_wait_starts() {
        let dir = std::env::temp_dir().join(format!(
            "wifi-connect-main-{}-qr-before-wait",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let txt = dir.join("wifi-connect-qr.txt");
        std::fs::write(&txt, "WIFI:T:WPA;S:Setup;P:secret;H:false;;").unwrap();
        let mut qr_files = qr::QrFiles::new();
        qr_files.published(txt.clone());

        let wait = wait_before_exit(qr_files, std::time::Duration::from_secs(3600), "test");
        tokio::pin!(wait);
        let still_waiting =
            tokio::time::timeout(std::time::Duration::from_secs(1), &mut wait).await;

        let left_behind = txt.exists();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(still_waiting.is_err(), "the wait should still be running");
        assert!(
            !left_behind,
            "the passphrase must be off disk for the whole wait, not just after it"
        );
    }
}
