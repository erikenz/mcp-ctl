//! Background daemon lifecycle: starting, stopping and inspecting `mcp-ctl up -d`.
//!
//! Everything here goes through the control channel in `src/control.rs`. Nothing in
//! mcp-ctl inspects `/proc`, sends signals to a PID it found somewhere, or guesses
//! whether a process is "ours" from its command line.

use anyhow::{Context, Result, bail};
use serde_json::json;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::config::{self, Paths, ToolConfig};
use crate::control::{self, StateFile, StatusReport};
use crate::http;
use crate::orchestrator::UpOptions;
use crate::platform;

/// How long `stop` waits for a daemon that was asked to shut down.
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// How long `up -d` waits for a freshly spawned daemon to report ready.
///
/// Reaching it is not fatal when the daemon answers control requests: it is then still
/// connecting to backends, and `up -d` reports that instead of killing it.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);

/// How large the daemon log may grow before it is rotated as a daemon starts.
const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;

/// How many lines `mcp-ctl logs` prints before following.
const LOG_TAIL_LINES: usize = 50;

/// The state of a daemon that is listening *right now*.
///
/// A state file whose control port does not answer belongs to a crashed daemon and
/// is removed, so nothing downstream has to reason about stale files.
pub fn running_state(paths: &Paths) -> Result<Option<StateFile>> {
    let Some(state) = control::read_state(paths)? else {
        return Ok(None);
    };
    if control::is_listening(&state) {
        return Ok(Some(state));
    }
    // One refused connection is not proof of death (a daemon may be between binding
    // its control port and serving it), so confirm before discarding it.
    sleep(Duration::from_millis(150));
    if control::is_listening(&state) {
        return Ok(Some(state));
    }
    control::remove_state(paths);
    Ok(None)
}

/// Refuse to start a second hub.
pub fn ensure_not_running(paths: &Paths) -> Result<()> {
    if let Some(state) = running_state(paths)? {
        bail!(
            "mcp-ctl is already running (PID {}, hub port {}).\nUse `mcp-ctl status` to inspect it, `mcp-ctl restart` to replace it, or `mcp-ctl stop` to stop it.",
            state.pid,
            state.hub_port
        );
    }
    Ok(())
}

/// Start `mcp-ctl up <args>` in the background, with its output appended to the log.
pub fn spawn_detached(paths: &Paths, args: &[String]) -> Result<u32> {
    ensure_not_running(paths)?;
    let exe = std::env::current_exe().context("could not determine the mcp-ctl executable path")?;
    paths.ensure_state_dir()?;
    rotate_log(paths);

    // Owner-only from creation: `--verbose-bodies` logs tool arguments and results.
    let log_file = platform::open_private_append(&paths.log_file)
        .with_context(|| format!("failed to open {}", paths.log_file.display()))?;
    // Also fix a log left by an earlier run under the process umask.
    let _ = platform::restrict_to_owner(&paths.log_file);
    let log_errors = log_file
        .try_clone()
        .context("failed to duplicate the log file handle")?;

    // `setsid` detaches the session but not the cgroup. Without a scope the daemon
    // stays inside the terminal's transient scope, and closing that terminal — or
    // systemd-oomd killing the scope under memory pressure — takes the daemon (and
    // every MCP server it supervises) down with it. `systemd-run --scope` puts it in
    // a sibling scope under `app.slice`. A scope is deliberate: unlike a transient
    // service it inherits this process's environment and working directory, so PATH
    // (mise, nvm, ...) and relative paths keep working exactly as before.
    let (mut command, scope) = match scope_launch(&exe, args) {
        Some((command, unit)) => (command, Some(unit)),
        None => {
            if cfg!(target_os = "linux") {
                errln!(
                    "warning: systemd-run is not available, so the daemon stays in this terminal's cgroup; \
                     closing the terminal or an OOM kill of its scope will stop it. The systemd user \
                     service in the README avoids this."
                );
            }
            let mut command = Command::new(&exe);
            command.args(args);
            (command, None)
        }
    };
    command
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_errors));
    // Detach from the terminal that started it, so closing the shell does not take
    // the daemon and every MCP server it supervises down with it.
    platform::detach(&mut command);

    let mut child = command
        .spawn()
        .with_context(|| format!("failed to start {}", exe.display()))?;

    // Wait for the daemon to say it is serving, instead of guessing with a fixed sleep.
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        if let Some(state) = control::read_state(paths)? {
            // A directly spawned daemon is our child. A scoped daemon is a child of
            // `systemd-run`, so its PID differs; the state file (and the control token
            // it carries) is the proof of identity. There was no state file before we
            // started, so anything that appears now belongs to this launch.
            let ours = scope.is_some() || state.pid == child.id();
            if ours && let Some(report) = control::query_status(&state) {
                if report.ready {
                    return Ok(state.pid);
                }
                if Instant::now() >= deadline {
                    // The daemon is up and answering control requests; it is only still
                    // connecting to a backend. Killing it here would turn one slow server
                    // (a locked vault, a slow `npx` download) into a failed start for every
                    // other server too. `status` reports it as starting until it is ready.
                    errln!(
                        "warning: {} is still connecting to its backends after {}s; it keeps \
                         running in the background.\nCheck `mcp-ctl status` in a moment.",
                        service_name(paths),
                        STARTUP_TIMEOUT.as_secs()
                    );
                    return Ok(state.pid);
                }
            }
        }
        if let Ok(Some(status)) = child.try_wait() {
            stop_launched(scope.as_deref());
            bail!(
                "mcp-ctl failed to start in the background ({status}).\nLast log lines:\n{}",
                tail(&paths.log_file, 10)
            );
        }
        if Instant::now() >= deadline {
            // Nothing answered control requests, so there is no service to keep: do not
            // leave the child we started behind. For a scope this also stops whatever
            // `systemd-run` started, in case the wrapper exited without its command.
            stop_launched(scope.as_deref());
            let _ = platform::terminate(&mut child);
            bail!(
                "mcp-ctl did not start within {}s.\nLast log lines:\n{}",
                STARTUP_TIMEOUT.as_secs(),
                tail(&paths.log_file, 10)
            );
        }
        sleep(Duration::from_millis(100));
    }
}

/// The `systemd-run --scope` command that starts the daemon in its own cgroup, and
/// the transient unit name that can stop it again.
fn scope_launch(exe: &Path, args: &[String]) -> Option<(Command, String)> {
    if !systemd_scope_available() {
        return None;
    }
    // A unique unit name: only one daemon per profile can run, but a stale or
    // concurrent scope with the same name would make `systemd-run` fail.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_nanos();
    let unit = format!("mcpctl-{}-{nanos}", std::process::id());
    let mut command = Command::new(platform::find_executable("systemd-run")?);
    command
        .arg("--user")
        .arg("--scope")
        .arg("--quiet")
        .arg(format!("--unit={unit}"))
        .arg("--")
        .arg(exe)
        .args(args);
    Some((command, unit))
}

/// Is there a systemd user manager that can create a transient scope?
fn systemd_scope_available() -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    let Some(systemctl) = platform::find_executable("systemctl") else {
        return false;
    };
    let Ok(output) = Command::new(systemctl)
        .args(["--user", "is-system-running"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    // `degraded` (exit 1) is common on a desktop and can still create scopes;
    // `starting` is transient. Anything else means there is no usable user manager.
    matches!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "running" | "degraded" | "starting"
    )
}

/// Stop a scope that a failed start may still be holding.
fn stop_launched(unit: Option<&str>) {
    let Some(unit) = unit else {
        return;
    };
    let _ = Command::new("systemctl")
        .args(["--user", "stop", &format!("{unit}.scope")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Stop the running daemon.
///
/// The daemon is asked over its control port first, which lets it stop its backends
/// and clean up. A process is only ever signalled after it has answered with the
/// control token, and only after the operator asked for it explicitly: a PID read from
/// a state file proves nothing on its own, since the daemon may have died and the
/// number been handed to something else.
pub fn stop(paths: &Paths, force: bool) -> Result<()> {
    let Some(state) = control::read_state(paths)? else {
        outln!("{} is not running.", service_name(paths));
        note_other_profiles(paths);
        return Ok(());
    };

    // An answer carrying this state file's own PID is the proof that the process we
    // would signal is still the daemon that wrote the file.
    let report = control::query_status(&state).filter(|report| report.pid == state.pid);

    let Some(report) = report else {
        if !control::is_listening(&state) {
            outln!(
                "{} is not running (removing the stale state file of PID {}).",
                service_name(paths),
                state.pid
            );
            control::remove_state(paths);
            note_other_profiles(paths);
            return Ok(());
        }

        // Something holds the control port without answering for it. That is not
        // enough to identify a process, so nothing is signalled.
        bail!(
            "something is listening on the control port of PID {} but did not answer with the \
             control token.\nmcp-ctl does not signal a process it cannot identify. It may still \
             be starting up (try again in a moment), or it may be wedged (kill PID {} yourself \
             if you are sure it is mcp-ctl).",
            state.pid,
            state.pid
        );
    };

    outln!("Stopping {} (PID {})...", service_name(paths), report.pid);
    let asked = control::request_shutdown(&state);

    if wait_until_stopped(&state, STOP_TIMEOUT) {
        control::remove_state(paths);
        outln!("{} stopped.", service_name(paths));
        note_other_profiles(paths);
        return Ok(());
    }

    if let Err(error) = asked {
        errln!("warning: {error}");
    }

    if !force {
        bail!(
            "PID {} is still running after {}s.\nRe-run `mcp-ctl stop --force` to kill it, or inspect it with `mcp-ctl status`.",
            state.pid,
            STOP_TIMEOUT.as_secs()
        );
    }

    outln!("Killing PID {}...", state.pid);
    platform::force_kill(state.pid)?;
    if wait_until_stopped(&state, STOP_TIMEOUT) {
        control::remove_state(paths);
        outln!("{} stopped.", service_name(paths));
        note_other_profiles(paths);
        return Ok(());
    }
    bail!("PID {} is still running after being killed", state.pid);
}

/// Other profiles whose daemon is still running, so `stop` can point at them.
fn note_other_profiles(current: &Paths) {
    let (Ok(config_root), Ok(state_root)) = (config::config_dir(), config::state_dir()) else {
        return;
    };
    let others: Vec<String> = config::profiles(&config_root)
        .into_iter()
        .filter(|name| *name != current.profile)
        .filter(|name| {
            config::paths_for_profile(&config_root, &state_root, name)
                .ok()
                .and_then(|paths| control::read_state(&paths).ok().flatten())
                .is_some_and(|state| control::is_listening(&state))
        })
        .collect();
    if others.is_empty() {
        return;
    }
    outln!(
        "note: {} other profile(s) still running: {} (`mcp-ctl stop <profile>` stops one)",
        others.len(),
        others.join(", ")
    );
}

/// Restart the daemon, or start it when it was not running.
pub fn restart(paths: &Paths, options: &UpOptions) -> Result<u32> {
    if control::read_state(paths)?.is_some() {
        stop(paths, false)?;
        // Give the operating system a moment to release the listening ports.
        sleep(Duration::from_millis(300));
    } else {
        outln!("mcp-ctl was not running; starting it now.");
    }

    let pid = spawn_detached(paths, &options.to_cli_args())?;
    outln!("mcp-ctl started in background (PID {pid}).");
    outln!("Logs: {}", paths.log_file.display());
    Ok(pid)
}

/// Report what the installation is doing: every profile, or the one detailed report when
/// there is only the default profile.
pub fn status_all(json: bool) -> Result<()> {
    let config_root = config::config_dir()?;
    let state_root = config::state_dir()?;
    let names = config::profiles(&config_root);

    // One profile means the detailed report, which is what a single-profile installation
    // has always printed.
    if names.len() == 1 {
        let paths = config::paths_for_profile(&config_root, &state_root, &names[0])?;
        return status(&paths, json);
    }

    let mut entries = Vec::new();
    for name in &names {
        let paths = config::paths_for_profile(&config_root, &state_root, name)?;
        let state = running_state(&paths)?;
        let report = state.as_ref().and_then(control::query_status);
        entries.push((name.clone(), state, report, configured_servers(&paths)));
    }

    if json {
        let profiles: Vec<serde_json::Value> = entries
            .iter()
            .map(|(name, state, report, configured)| {
                json!({
                    "profile": name,
                    "running": state.is_some(),
                    "pid": state.as_ref().map(|state| state.pid),
                    "servers_configured": configured,
                    "status": report,
                })
            })
            .collect();
        outln!(
            "{}",
            serde_json::to_string_pretty(&json!({ "profiles": profiles }))?
        );
        return Ok(());
    }

    outln!("Profiles ({})", entries.len());
    let width = entries
        .iter()
        .map(|(name, ..)| name.len())
        .max()
        .unwrap_or(0);
    for (name, state, report, configured) in &entries {
        match (state, report) {
            (Some(state), Some(report)) => outln!(
                "  ● {name:width$}  running (PID {}, hub port {}, {} tools from {} server(s), up {})",
                state.pid,
                report.hub_port,
                report.total_tools,
                report.servers.len(),
                format_duration(report.uptime_secs)
            ),
            (Some(state), None) => outln!(
                "  ● {name:width$}  running (PID {}) but did not answer a status request",
                state.pid
            ),
            (None, _) => match configured {
                Some(count) => {
                    outln!("  ○ {name:width$}  not running ({count} server(s) configured)")
                }
                None => outln!("  ○ {name:width$}  not running"),
            },
        }
    }
    outln!(
        "\n`mcp-ctl status <profile>` shows one of them, `mcp-ctl --profile <name> up -d` starts one."
    );
    Ok(())
}

/// How many servers a profile has configured, when its file can be read.
fn configured_servers(paths: &Paths) -> Option<usize> {
    configured_names(paths).map(|names| names.len())
}

/// The server names the profile file holds, whatever their state.
fn configured_names(paths: &Paths) -> Option<Vec<String>> {
    let tool_config = ToolConfig::load_from(&paths.config_file).ok()?;
    Some(tool_config.mcp_servers.keys().cloned().collect())
}

/// The enabled server names in the profile file, the ones `server start` can start.
fn enabled_names(paths: &Paths) -> Option<Vec<String>> {
    let tool_config = ToolConfig::load_from(&paths.config_file).ok()?;
    Some(
        tool_config
            .mcp_servers
            .iter()
            .filter(|(_, server)| server.enabled)
            .map(|(name, _)| name.clone())
            .collect(),
    )
}

/// Report what the daemon is doing, or that nothing is running.
pub fn status(paths: &Paths, as_json: bool) -> Result<()> {
    let state = running_state(paths)?;

    if as_json {
        // The same information a tray icon or a health script would want.
        match &state {
            Some(state) => {
                let value = json!({
                    "running": true,
                    "pid": state.pid,
                    "control_port": state.control_port,
                    "log_file": state.log_file.display().to_string(),
                    "status": control::query_status(state),
                });
                outln!("{}", serde_json::to_string_pretty(&value)?);
            }
            None => outln!(
                "{}",
                serde_json::to_string_pretty(&json!({"running": false}))?
            ),
        }
        return Ok(());
    }

    let Some(state) = state else {
        outln!("○ {} is not running.", service_name(paths));
        return Ok(());
    };

    match control::query_status(&state) {
        Some(report) => print_status(paths, &report),
        None => {
            outln!(
                "● {} is running (PID {}) but did not answer a status request.",
                service_name(paths),
                state.pid
            );
            outln!("  Control port: {}", state.control_port);
        }
    }
    Ok(())
}

/// What this installation calls itself in messages: `mcp-ctl`, or `mcp-ctl (work)` for a
/// profile, so two daemons are never confused for one.
fn service_name(paths: &Paths) -> String {
    if paths.profile == config::DEFAULT_PROFILE {
        "mcp-ctl".to_string()
    } else {
        format!("mcp-ctl ({})", paths.profile)
    }
}

fn print_status(paths: &Paths, report: &StatusReport) {
    outln!(
        "● {} is {} (PID {}, version {}, up {})",
        service_name(paths),
        if report.ready { "running" } else { "starting" },
        report.pid,
        report.version,
        format_duration(report.uptime_secs)
    );
    // `0.0.0.0`/`::` accept loopback connections; a specific bind is probed at its
    // real address so a LAN-only hub is not reported as broken.
    let bind = if report.hub_bind.is_unspecified() {
        if report.hub_bind.is_ipv6() {
            std::net::Ipv6Addr::LOCALHOST.into()
        } else {
            std::net::Ipv4Addr::LOCALHOST.into()
        }
    } else {
        report.hub_bind
    };
    let host = if bind.is_ipv6() {
        format!("[{bind}]")
    } else {
        bind.to_string()
    };
    outln!("  Hub:      http://{host}:{}/mcp", report.hub_port);
    if let Some(proxy_port) = report.proxy_port {
        let methods = if report.auth_methods.is_empty() {
            "no authentication configured".to_string()
        } else {
            report.auth_methods.join(", ")
        };
        outln!("  Auth:     http://127.0.0.1:{proxy_port}/mcp ({methods})");
    } else if !report.auth_methods.is_empty() {
        // A bearer token is checked by the hub itself; there is no proxy port.
        outln!("  Auth:     {} (hub)", report.auth_methods.join(", "));
    }
    if let Some(external_url) = &report.external_url {
        outln!("  External: {external_url}/mcp");
    }
    if report.servers.is_empty() {
        outln!("  Servers:  none");
    } else {
        let servers = report
            .servers
            .iter()
            .map(|server| {
                if server.alive {
                    format!("{} ({} tools)", server.name, server.tools)
                } else if server.stopped {
                    format!("{} (stopped)", server.name)
                } else {
                    format!("{} (exited)", server.name)
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        outln!(
            "  Servers:  {servers} — {} tools, {} calls served",
            report.total_tools,
            report.calls
        );
    }
    // Configured, but not running: a `serve: false` entry waiting to be started, or one
    // stopped on purpose. This is the on-demand workflow's list.
    if let Some(configured) = enabled_names(paths) {
        let known: std::collections::BTreeSet<&str> = report
            .servers
            .iter()
            .map(|server| server.name.as_str())
            .collect();
        let idle = configured
            .iter()
            .filter(|name| !known.contains(name.as_str()))
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        if !idle.is_empty() {
            outln!("  Idle:     {idle} — start one with `mcp-ctl server start <name>`");
        }
    }
    outln!("  Log:      {}", report.log_file.display());

    // The control channel answering only proves the daemon process is alive; the
    // endpoint that clients use is a separate thread. A dead accept loop still holds
    // the port, so ask it for a real HTTP response.
    if report.ready && !http::is_serving(bind, report.hub_port) {
        errln!(
            "warning: the hub at {bind}:{} did not answer a health check; it may be wedged. Restart it with `mcp-ctl restart` (or `stop --force`).",
            report.hub_port
        );
    }
}

/// `221` -> `3m 41s`.
fn format_duration(seconds: u64) -> String {
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let seconds = seconds % 60;
    if hours > 0 {
        format!("{hours}h {minutes}m")
    } else if minutes > 0 {
        format!("{minutes}m {seconds}s")
    } else {
        format!("{seconds}s")
    }
}

/// Print the daemon log, optionally following it until interrupted.
pub fn logs(paths: &Paths, follow: bool) -> Result<()> {
    if !paths.log_file.exists() {
        outln!("No log file yet at {}.", paths.log_file.display());
        outln!("Start a background daemon with `mcp-ctl up -d`.");
        return Ok(());
    }

    let contents = fs::read_to_string(&paths.log_file)
        .with_context(|| format!("failed to read {}", paths.log_file.display()))?;
    let lines: Vec<&str> = contents.lines().collect();
    let start = lines.len().saturating_sub(LOG_TAIL_LINES);
    for line in &lines[start..] {
        outln!("{line}");
    }

    if !follow {
        return Ok(());
    }

    let mut offset = contents.len() as u64;
    loop {
        sleep(Duration::from_millis(250));
        let Ok(metadata) = fs::metadata(&paths.log_file) else {
            continue;
        };
        if metadata.len() < offset {
            // The log was rotated underneath us: start again from the top.
            offset = 0;
        }
        if metadata.len() <= offset {
            continue;
        }
        let mut file = fs::File::open(&paths.log_file)
            .with_context(|| format!("failed to open {}", paths.log_file.display()))?;
        file.seek(SeekFrom::Start(offset))
            .with_context(|| format!("failed to seek in {}", paths.log_file.display()))?;
        let mut appended = String::new();
        file.read_to_string(&mut appended)
            .with_context(|| format!("failed to read {}", paths.log_file.display()))?;
        offset += appended.len() as u64;
        for line in appended.lines() {
            outln!("{line}");
        }
    }
}

/// Rotate the daemon log once it has grown past `MAX_LOG_BYTES`.
///
/// Rotation happens when a daemon starts, which keeps a busy install bounded without a
/// background timer. A daemon that runs for months should be rotated by the system
/// (logrotate on Linux, `newsyslog` on macOS).
fn rotate_log(paths: &Paths) {
    let Ok(metadata) = fs::metadata(&paths.log_file) else {
        return;
    };
    if metadata.len() < MAX_LOG_BYTES {
        return;
    }
    let previous = paths.log_file.with_extension("log.1");
    let _ = fs::remove_file(&previous);
    let _ = fs::rename(&paths.log_file, &previous);
}

/// Wait for the control port of a daemon to stop answering.
fn wait_until_stopped(state: &StateFile, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        // The port is gone only when the process really is: a daemon that stopped
        // answering but still holds the port has not stopped.
        if !control::is_listening(state) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        sleep(Duration::from_millis(100));
    }
}

/// The last `count` lines of a file, for startup failure messages.
fn tail(path: &Path, count: usize) -> String {
    let Ok(contents) = fs::read_to_string(path) else {
        return format!("  (could not read {})", path.display());
    };
    let lines: Vec<&str> = contents.lines().collect();
    if lines.is_empty() {
        return "  (the log is empty)".to_string();
    }
    let start = lines.len().saturating_sub(count);
    lines[start..]
        .iter()
        .map(|line| format!("  {line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::path::PathBuf;

    fn state_for(port: u16) -> StateFile {
        StateFile {
            format: StateFile::FORMAT,
            pid: 4242,
            version: "test".to_string(),
            control_port: port,
            token: "token".to_string(),
            hub_port: 37373,
            proxy_port: None,
            external_url: None,
            log_file: PathBuf::from("test.log"),
            started_at: control::now_secs(),
        }
    }

    fn sandbox_paths(tag: &str) -> Paths {
        let dir = std::env::temp_dir().join(format!("mcp-ctl-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Paths {
            profile: crate::config::DEFAULT_PROFILE.to_string(),
            config_file: dir.join("config.json"),
            env_file: dir.join(".env"),
            state_file: dir.join("daemon.json"),
            log_file: dir.join("mcp-ctl.log"),
            state_dir: dir.clone(),
            config_dir: dir,
        }
    }

    #[test]
    fn a_daemon_that_does_not_answer_yet_keeps_its_state_file() {
        // A daemon that is still starting (or wedged) accepts the connection but does
        // not answer. Discarding its state file would leave it running and invisible.
        let paths = sandbox_paths("daemon-busy");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        control::write_state(&paths, &state_for(port)).unwrap();

        let state = running_state(&paths)
            .expect("the state file is readable")
            .expect("a listening daemon counts as running");
        assert_eq!(state.control_port, port);
        assert!(paths.state_file.exists(), "the state file must survive");

        let _ = std::fs::remove_dir_all(&paths.state_dir);
    }

    #[test]
    fn a_state_file_nobody_listens_for_is_removed() {
        // The control port is closed, so the daemon behind this file is gone.
        let paths = sandbox_paths("daemon-stale");
        control::write_state(&paths, &state_for(closed_port())).unwrap();

        assert!(running_state(&paths).unwrap().is_none());
        assert!(!paths.state_file.exists());

        let _ = std::fs::remove_dir_all(&paths.state_dir);
    }

    /// A loopback port nothing is listening on right now.
    ///
    /// Tests run in parallel and ephemeral ports are reused, so the port is checked
    /// before it is handed out instead of being assumed free.
    fn closed_port() -> u16 {
        for _ in 0..20 {
            let probe = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = probe.local_addr().unwrap().port();
            drop(probe);
            if !control::is_listening(&state_for(port)) {
                return port;
            }
        }
        panic!("could not find a free loopback port");
    }

    #[test]
    fn stop_refuses_to_signal_a_process_it_cannot_identify() {
        // A state file whose control port is held by something that does not answer with
        // the token: the PID in the file may be a recycled number, so `--force` must
        // refuse rather than kill it.
        let paths = sandbox_paths("daemon-unverified");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // A PID that cannot exist, so a regression cannot kill anything real.
        let mut state = state_for(port);
        state.pid = 999_999;
        control::write_state(&paths, &state).unwrap();

        let error = stop(&paths, true).expect_err("an unverified daemon is not killed");
        let message = error.to_string();
        assert!(message.contains("cannot identify"), "{message}");
        assert!(paths.state_file.exists(), "the state file is kept");

        let _ = std::fs::remove_dir_all(&paths.state_dir);
    }

    #[test]
    fn durations_are_human_readable() {
        assert_eq!(format_duration(0), "0s");
        assert_eq!(format_duration(45), "45s");
        assert_eq!(format_duration(221), "3m 41s");
        assert_eq!(format_duration(7325), "2h 2m");
    }

    #[test]
    fn tail_returns_the_last_lines() {
        let path = std::env::temp_dir().join(format!("mcp-ctl-tail-{}.log", std::process::id()));
        fs::write(&path, "one\ntwo\nthree\n").unwrap();
        let text = tail(&path, 2);
        let _ = fs::remove_file(&path);
        assert_eq!(text, "  two\n  three");
    }
}
