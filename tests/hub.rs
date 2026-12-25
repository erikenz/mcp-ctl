//! End-to-end tests through the real binary: the hub, its HTTP endpoint, and the
//! daemon lifecycle (including that stopping the daemon stops the backends).
//!
//! These need the fake MCP server, which is only built with the `test-support`
//! feature:
//!
//! ```text
//! cargo test --all-features
//! ```

#![cfg(feature = "test-support")]

mod common;

use common::{HttpResponse, Sandbox, fake_server_entry, http, json_string, mcp_json_with};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

/// A daemon started for one test, stopped again when the test ends.
struct Daemon {
    sandbox: Sandbox,
    hub_port: u16,
}

impl Daemon {
    fn start(sandbox: Sandbox) -> Self {
        Self::start_with(
            sandbox,
            &["up", "-d", "--no-tunnel", "--no-auth", "--port=0"],
        )
    }

    fn start_with(sandbox: Sandbox, args: &[&str]) -> Self {
        let output = sandbox.run(args);
        assert!(
            output.status.success(),
            "up -d failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let hub_port = read_hub_port(&sandbox);
        Self { sandbox, hub_port }
    }

    fn post(&self, body: Value) -> HttpResponse {
        self.request("POST", "/mcp", Some(body.to_string()), &[])
    }

    fn call_tool(&self, name: &str) -> HttpResponse {
        self.post(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": {} }
        }))
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<String>,
        headers: &[(&str, &str)],
    ) -> HttpResponse {
        http(self.hub_port, method, path, body.as_deref(), headers)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        // Never leave a daemon (and its backends) behind, whatever the test did.
        let _ = self.sandbox.run(&["stop", "--force"]);
    }
}

/// Wait for the daemon to write a state file and report the hub port it bound.
fn read_hub_port(sandbox: &Sandbox) -> u16 {
    let path = sandbox.state_dir().join("daemon.json");
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(&path)
            && let Ok(state) = serde_json::from_str::<Value>(&text)
            && let Some(port) = state.get("hub_port").and_then(Value::as_u64)
            && port != 0
        {
            return port as u16;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!(
        "the daemon did not write a usable state file at {}",
        path.display()
    );
}

#[test]
fn initialize_and_tools_list_are_served() {
    let sandbox = Sandbox::new("hub-init");
    sandbox.mcp_json(&mcp_json_with(&[fake_server_entry("alpha", &[])]));
    let daemon = Daemon::start(sandbox);

    let initialize = daemon.post(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-06-18" }
    }));
    assert_eq!(initialize.status, 200, "{}", initialize.body);
    let initialize = initialize.json();
    assert_eq!(initialize["result"]["protocolVersion"], json!("2025-06-18"));
    assert_eq!(initialize["result"]["serverInfo"]["name"], json!("mcp-ctl"));

    let tools = daemon.post(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }));
    let tools = tools.json();
    let names: Vec<String> = tools["result"]["tools"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|tool| tool["name"].as_str().map(str::to_string))
        .collect();
    assert!(names.contains(&"echo".to_string()), "{names:?}");
    assert!(names.contains(&"slow".to_string()), "{names:?}");
    assert!(names.contains(&"fail".to_string()), "{names:?}");
}

#[test]
fn a_tool_call_reaches_the_backend() {
    let sandbox = Sandbox::new("hub-call");
    sandbox.mcp_json(&mcp_json_with(&[fake_server_entry("alpha", &[])]));
    let daemon = Daemon::start(sandbox);

    let response = daemon.post(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "echo", "arguments": { "hello": "world" } }
    }));
    assert_eq!(response.status, 200, "{}", response.body);
    let text = response.json()["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(text.contains("world"), "{text}");
}

#[test]
fn backend_errors_keep_their_code_and_data() {
    let sandbox = Sandbox::new("hub-error");
    sandbox.mcp_json(&mcp_json_with(&[fake_server_entry("alpha", &[])]));
    let daemon = Daemon::start(sandbox);

    let body = daemon.call_tool("fail").json();
    assert_eq!(body["error"]["code"], json!(-32000));
    assert_eq!(body["error"]["message"], json!("fake failure"));
    assert_eq!(body["error"]["data"]["detail"], json!("as requested"));
}

#[test]
fn unknown_tools_and_methods_are_reported() {
    let sandbox = Sandbox::new("hub-unknown");
    sandbox.mcp_json(&mcp_json_with(&[fake_server_entry("alpha", &[])]));
    let daemon = Daemon::start(sandbox);

    let tool = daemon.call_tool("nope").json();
    assert_eq!(tool["error"]["code"], json!(-32601));
    assert!(
        tool["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("unknown tool")
    );

    let method = daemon
        .post(json!({ "jsonrpc": "2.0", "id": 5, "method": "resources/list" }))
        .json();
    assert_eq!(method["error"]["code"], json!(-32601));
}

#[test]
fn notifications_get_an_empty_accepted_response() {
    let sandbox = Sandbox::new("hub-notify");
    sandbox.mcp_json(&mcp_json_with(&[fake_server_entry("alpha", &[])]));
    let daemon = Daemon::start(sandbox);

    let response = daemon.post(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
    assert_eq!(response.status, 202, "{}", response.body);
    assert!(response.body.is_empty(), "{}", response.body);
}

#[test]
fn browser_origins_are_checked() {
    let sandbox = Sandbox::new("hub-origin");
    sandbox.mcp_json(&mcp_json_with(&[fake_server_entry("alpha", &[])]));
    let daemon = Daemon::start(sandbox);

    let body = json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/list" }).to_string();

    let same_origin = format!("http://127.0.0.1:{}", daemon.hub_port);
    let allowed = daemon.request(
        "POST",
        "/mcp",
        Some(body.clone()),
        &[("Origin", same_origin.as_str())],
    );
    assert_eq!(allowed.status, 200, "{}", allowed.body);

    let refused = daemon.request(
        "POST",
        "/mcp",
        Some(body),
        &[("Origin", "https://evil.example")],
    );
    assert_eq!(refused.status, 403, "{}", refused.body);
}

#[test]
fn only_post_is_available_on_the_endpoint() {
    let sandbox = Sandbox::new("hub-methods");
    sandbox.mcp_json(&mcp_json_with(&[fake_server_entry("alpha", &[])]));
    let daemon = Daemon::start(sandbox);

    let get = daemon.request("GET", "/mcp", None, &[]);
    assert_eq!(get.status, 405);
    assert!(
        get.head.to_lowercase().contains("allow: post"),
        "{}",
        get.head
    );

    let unknown = daemon.request("POST", "/nope", Some(json!({}).to_string()), &[]);
    assert_eq!(unknown.status, 404);

    let health = daemon.request("GET", "/healthz", None, &[]);
    assert_eq!(health.status, 200);
    assert_eq!(health.body, "ok");
}

#[test]
fn a_backend_that_prints_a_non_utf8_line_still_serves() {
    let sandbox = Sandbox::new("hub-garbage");
    sandbox.mcp_json(&mcp_json_with(&[fake_server_entry(
        "alpha",
        &["--garbage"],
    )]));
    let daemon = Daemon::start(sandbox);

    // The stray byte is skipped like any other unsolicited line; the handshake and
    // the tool call must both survive it.
    let tools = daemon.post(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }));
    assert_eq!(tools.status, 200, "{}", tools.body);
    assert!(tools.body.contains("echo"), "{}", tools.body);

    let call = daemon.call_tool("echo");
    assert_eq!(call.status, 200, "{}", call.body);
    assert!(call.json()["result"].is_object(), "{}", call.body);
}

#[test]
fn invalid_json_is_reported_as_a_parse_error() {
    let sandbox = Sandbox::new("hub-parse");
    sandbox.mcp_json(&mcp_json_with(&[fake_server_entry("alpha", &[])]));
    let daemon = Daemon::start(sandbox);

    let response = daemon.request("POST", "/mcp", Some("this is not json".to_string()), &[]);
    assert_eq!(response.status, 400);
    assert_eq!(response.json()["error"]["code"], json!(-32700));
}

#[test]
fn tool_timeouts_are_reported_and_the_daemon_survives() {
    let sandbox = Sandbox::new("hub-timeout");
    sandbox.mcp_json(&mcp_json_with(&[fake_server_entry("alpha", &[])]));
    sandbox.config_json(r#"{ "server": { "tool_timeout_secs": 1 } }"#);
    let daemon = Daemon::start(sandbox);

    let body = daemon.call_tool("slow").json();
    let message = body["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(message.contains("did not answer"), "{message}");
    assert!(message.contains("within 1s"), "{message}");

    // A timeout is not fatal: other calls still work afterwards.
    let tools = daemon.post(json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/list" }));
    assert_eq!(tools.status, 200);
}

#[test]
fn colliding_and_prefixed_tool_names_stay_distinct() {
    let sandbox = Sandbox::new("hub-prefix");
    let command = json_string(env!("CARGO_BIN_EXE_mcp-fake-server"));
    let prefixed = format!(
        r#""gamma": {{ "command": {command}, "args": ["--tool", "search"], "prefix": "px", "serve": true }}"#
    );
    sandbox.mcp_json(&mcp_json_with(&[
        fake_server_entry("alpha", &["--tool", "search"]),
        fake_server_entry("beta", &["--tool", "search"]),
        prefixed,
    ]));
    let daemon = Daemon::start(sandbox);

    let tools = daemon.post(json!({ "jsonrpc": "2.0", "id": 8, "method": "tools/list" }));
    let tools = tools.json();
    let names: Vec<String> = tools["result"]["tools"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|tool| tool["name"].as_str().map(str::to_string))
        .collect();

    assert!(names.contains(&"search".to_string()), "{names:?}");
    assert!(names.contains(&"beta_search".to_string()), "{names:?}");
    assert!(names.contains(&"px_search".to_string()), "{names:?}");

    // The renamed tool still routes to the right backend.
    let renamed = daemon.call_tool("px_search");
    assert_eq!(renamed.status, 200, "{}", renamed.body);
    assert!(
        renamed.json()["result"]["content"].is_array(),
        "{}",
        renamed.body
    );
}

#[test]
fn profiles_run_and_stop_independently() {
    let sandbox = Sandbox::new("hub-profiles");
    sandbox.mcp_json(&mcp_json_with(&[fake_server_entry("alpha", &[])]));
    sandbox.config_json(r#"{ "server": { "listen_port": 0 } }"#);

    // A second profile with its own catalogue and its own settings.
    let work_file = sandbox.config_dir.join("config.work.json");
    let mut contents = mcp_json_with(&[fake_server_entry("beta", &[])]);
    contents.insert_str(contents.len() - 1, r#", "server": { "listen_port": 0 }"#);
    std::fs::write(&work_file, contents).unwrap();

    let default_daemon = Daemon::start(sandbox);
    let sandbox = &default_daemon.sandbox;

    let work_up = sandbox.run(&[
        "--profile",
        "work",
        "up",
        "-d",
        "--no-tunnel",
        "--no-auth",
        "--port=0",
    ]);
    assert!(
        work_up.status.success(),
        "up -d for the work profile failed: {}",
        String::from_utf8_lossy(&work_up.stderr)
    );

    // Two daemons, two state files, two catalogues.
    let work_port = read_hub_port_in(&sandbox.state_dir().join("profiles").join("work"));
    assert_ne!(work_port, default_daemon.hub_port);
    let work_tools = tools_at(work_port);
    assert!(work_tools.contains(&"echo".to_string()), "{work_tools:?}");

    let all = sandbox.run(&["status"]);
    let stdout = String::from_utf8_lossy(&all.stdout);
    assert!(stdout.contains("running"), "{stdout}");
    assert!(stdout.contains("default"), "{stdout}");
    assert!(stdout.contains("work"), "{stdout}");

    // Stopping one profile leaves the other serving.
    let stopped = sandbox.run(&["--profile", "work", "stop"]);
    assert!(
        stopped.status.success(),
        "{}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    assert!(
        !sandbox
            .state_dir()
            .join("profiles")
            .join("work")
            .join("daemon.json")
            .exists(),
        "the work profile's state file is removed"
    );
    assert!(
        sandbox.state_dir().join("daemon.json").exists(),
        "the default profile keeps running"
    );
    let default_tools = tools_at(default_daemon.hub_port);
    assert!(
        default_tools.contains(&"echo".to_string()),
        "{default_tools:?}"
    );

    // And it says which profile is still up.
    let stopped_again = sandbox.run(&["stop", "--profile", "work"]);
    let stdout = String::from_utf8_lossy(&stopped_again.stdout);
    assert!(stdout.contains("not running"), "{stdout}");
    assert!(stdout.contains("default"), "{stdout}");
}

/// The hub port recorded in a state directory.
fn read_hub_port_in(state_dir: &std::path::Path) -> u16 {
    let path = state_dir.join("daemon.json");
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(&path)
            && let Ok(state) = serde_json::from_str::<Value>(&text)
            && let Some(port) = state.get("hub_port").and_then(Value::as_u64)
            && port != 0
        {
            return port as u16;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("no usable state file at {}", path.display());
}

/// The tool names a hub publishes.
fn tools_at(port: u16) -> Vec<String> {
    let response = http(
        port,
        "POST",
        "/mcp",
        Some(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }).to_string()),
        &[],
    );
    response.json()["result"]["tools"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|tool| tool["name"].as_str().map(str::to_string))
        .collect()
}

#[test]
fn stopping_the_daemon_stops_the_backends() {
    let sandbox = Sandbox::new("hub-stop");
    let exit_file = sandbox.dir.join("backend-exited");
    let exit_file_text = exit_file.to_string_lossy().to_string();
    let entry = fake_server_entry("alpha", &["--exit-file", &exit_file_text]);
    sandbox.mcp_json(&mcp_json_with(&[entry]));
    let daemon = Daemon::start(sandbox);

    // The backend is up and answering before we stop anything.
    let tools = daemon.post(json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/list" }));
    assert_eq!(tools.status, 200);

    let stop = daemon.sandbox.run(&["stop"]);
    assert!(
        stop.status.success(),
        "{}",
        String::from_utf8_lossy(&stop.stderr)
    );
    assert!(String::from_utf8_lossy(&stop.stdout).contains("stopped"));

    // Closing the backend's stdin is what asks it to exit, and it says so on disk.
    assert!(
        exit_file.is_file(),
        "the backend should have exited when the daemon stopped"
    );
}

#[test]
fn a_second_daemon_is_refused() {
    let sandbox = Sandbox::new("hub-twice");
    sandbox.mcp_json(&mcp_json_with(&[fake_server_entry("alpha", &[])]));
    let daemon = Daemon::start(sandbox);

    let second = daemon
        .sandbox
        .run(&["up", "-d", "--no-tunnel", "--no-auth", "--port=0"]);
    assert!(!second.status.success());
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(stderr.contains("already running"), "{stderr}");
}

#[test]
fn a_server_whose_secret_cannot_be_resolved_is_skipped() {
    let sandbox = Sandbox::new("hub-secret-skip");
    let broken = r#""broken": {
        "command": "true",
        "serve": true,
        "env": {
            "TOKEN": { "source": "command", "run": "mcp-ctl-definitely-missing-secret-command" }
        }
    }"#;
    sandbox.mcp_json(&mcp_json_with(&[
        fake_server_entry("alpha", &[]),
        broken.to_string(),
    ]));

    // The daemon must start with the healthy server, not fail because one secret is
    // unavailable.
    let daemon = Daemon::start(sandbox);
    let names = tools_at(daemon.hub_port);
    assert!(names.contains(&"echo".to_string()), "{names:?}");

    let log = std::fs::read_to_string(daemon.sandbox.state_dir().join("mcp-ctl.log"))
        .expect("the daemon log is readable");
    assert!(log.contains("skipping 'broken'"), "{log}");
    assert!(
        log.contains("mcp-ctl-definitely-missing-secret-command"),
        "{log}"
    );
}

#[cfg(unix)]
#[test]
fn a_secret_lookup_that_hangs_does_not_hold_up_the_daemon() {
    // The reported case: `rbw` waits for an unlock prompt that a detached daemon
    // cannot show. The server that needs it is skipped after the bounded lookup; the
    // others are served and `up -d` does not kill the daemon.
    let sandbox = Sandbox::new("hub-secret-timeout");
    // Keep the test fast: the default is 30s, and this lookup is deliberately stuck.
    sandbox.config_json(r#"{"server":{"secret_timeout_secs":1}}"#);
    let broken = r#""broken": {
        "command": "true",
        "serve": true,
        "env": {
            "TOKEN": { "source": "command", "run": "sh", "args": ["-c", "sleep 30"] }
        }
    }"#;
    sandbox.mcp_json(&mcp_json_with(&[
        fake_server_entry("alpha", &[]),
        broken.to_string(),
    ]));

    let daemon = Daemon::start(sandbox);
    let names = tools_at(daemon.hub_port);
    assert!(names.contains(&"echo".to_string()), "{names:?}");

    let log = std::fs::read_to_string(daemon.sandbox.state_dir().join("mcp-ctl.log"))
        .expect("the daemon log is readable");
    assert!(log.contains("skipping 'broken'"), "{log}");
    assert!(log.contains("did not finish within"), "{log}");
}

#[test]
fn a_detached_daemon_and_restart_keep_the_config_override() {
    let sandbox = Sandbox::new("hub-overrides");
    // The default profile would serve nothing (and pick the default port); only the
    // override points at a file with a server in it.
    sandbox.mcp_json(r#"{"mcpServers":{}}"#);
    sandbox.config_json(r#"{ "server": { "listen_port": 37373 } }"#);

    let work = sandbox.dir.join("work");
    std::fs::create_dir_all(&work).unwrap();
    let config = work.join("config.json");
    let mut contents = mcp_json_with(&[fake_server_entry("alpha", &[])]);
    contents.insert_str(contents.len() - 1, r#", "server": { "listen_port": 0 }"#);
    std::fs::write(&config, contents).unwrap();

    let config_arg = config.to_string_lossy().to_string();
    let daemon = Daemon::start_with(
        sandbox,
        &[
            "--config",
            &config_arg,
            "up",
            "-d",
            "--no-tunnel",
            "--no-auth",
        ],
    );
    assert_ne!(
        daemon.hub_port, 37373,
        "the daemon must have read the override config, not the default one"
    );

    let tools = daemon.post(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }));
    let names: Vec<String> = tools.json()["result"]["tools"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|tool| tool["name"].as_str().map(str::to_string))
        .collect();
    assert!(
        names.contains(&"echo".to_string()),
        "the daemon must have read the override catalogue: {names:?}"
    );

    // Restart is the same code path the tray uses; it must rebuild the same command.
    let restarted = daemon.sandbox.run(&[
        "--config",
        &config_arg,
        "restart",
        "--no-tunnel",
        "--no-auth",
    ]);
    assert!(
        restarted.status.success(),
        "restart failed: {}",
        String::from_utf8_lossy(&restarted.stderr)
    );

    let hub_port = read_hub_port(&daemon.sandbox);
    let tools = http(
        hub_port,
        "POST",
        "/mcp",
        Some(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }).to_string()),
        &[],
    );
    assert_eq!(tools.status, 200, "{}", tools.body);
    assert!(
        tools.body.contains("echo"),
        "the restarted daemon must serve the override catalogue: {}",
        tools.body
    );
}

#[test]
fn backends_honor_cwd_and_env_clear() {
    let sandbox = Sandbox::new("hub-cwd");
    let workdir = sandbox.dir.join("workdir");
    std::fs::create_dir_all(&workdir).unwrap();
    let cwd_file = sandbox.dir.join("cwd.txt");
    let env_file = sandbox.dir.join("env.txt");

    let command = json_string(env!("CARGO_BIN_EXE_mcp-fake-server"));
    let entry = format!(
        r#""alpha": {{
            "command": {command},
            "args": ["--cwd-file", {}, "--env-file", {}],
            "cwd": {},
            "env_clear": true,
            "env": {{ "MCP_CTL_TEST_SET": "yes" }},
            "serve": true
        }}"#,
        json_string(&cwd_file.to_string_lossy()),
        json_string(&env_file.to_string_lossy()),
        json_string(&workdir.to_string_lossy()),
    );
    sandbox.mcp_json(&mcp_json_with(&[entry]));

    let output = sandbox
        .command()
        .env("MCP_CTL_TEST_LEAK", "leaked")
        .args(["up", "-d", "--no-tunnel", "--no-auth", "--port=0"])
        .output()
        .expect("run the mcp-ctl binary");
    assert!(
        output.status.success(),
        "up -d failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let daemon = Daemon {
        hub_port: read_hub_port(&sandbox),
        sandbox,
    };

    let recorded_cwd = wait_for_text(&cwd_file, Duration::from_secs(10));
    assert_eq!(
        std::fs::canonicalize(recorded_cwd.trim()).unwrap(),
        std::fs::canonicalize(&workdir).unwrap(),
        "the backend must start in its configured cwd"
    );

    let environment = wait_for_text(&env_file, Duration::from_secs(10));
    assert!(
        environment.contains("MCP_CTL_TEST_SET=yes"),
        "the configured env must be visible: {environment}"
    );
    assert!(
        !environment.contains("MCP_CTL_TEST_LEAK"),
        "env_clear must hide the daemon's environment: {environment}"
    );

    drop(daemon);
}

#[test]
fn run_honors_cwd_and_env_clear() {
    let sandbox = Sandbox::new("run-cwd");
    let workdir = sandbox.dir.join("workdir");
    std::fs::create_dir_all(&workdir).unwrap();
    let cwd_file = sandbox.dir.join("cwd.txt");
    let env_file = sandbox.dir.join("env.txt");

    let command = json_string(env!("CARGO_BIN_EXE_mcp-fake-server"));
    let entry = format!(
        r#""alpha": {{
            "command": {command},
            "args": ["--cwd-file", {}, "--env-file", {}],
            "cwd": {},
            "env_clear": true,
            "env": {{ "MCP_CTL_TEST_SET": "yes" }}
        }}"#,
        json_string(&cwd_file.to_string_lossy()),
        json_string(&env_file.to_string_lossy()),
        json_string(&workdir.to_string_lossy()),
    );
    sandbox.mcp_json(&mcp_json_with(&[entry]));

    let mut child = sandbox
        .command()
        .env("MCP_CTL_TEST_LEAK", "leaked")
        .args(["run", "alpha"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("run mcp-ctl run");

    let recorded_cwd = wait_for_text(&cwd_file, Duration::from_secs(10));
    let environment = wait_for_text(&env_file, Duration::from_secs(10));

    // Closing stdin is the protocol's shutdown signal; the fake server exits cleanly.
    drop(child.stdin.take());
    let status = child.wait().expect("wait for mcp-ctl run");
    assert!(status.success(), "mcp-ctl run exited with {status}");

    assert_eq!(
        std::fs::canonicalize(recorded_cwd.trim()).unwrap(),
        std::fs::canonicalize(&workdir).unwrap()
    );
    assert!(
        environment.contains("MCP_CTL_TEST_SET=yes"),
        "{environment}"
    );
    assert!(!environment.contains("MCP_CTL_TEST_LEAK"), "{environment}");
}

/// Wait for a file to exist and return its contents.
fn wait_for_text(path: &std::path::Path, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(path) {
            return text;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("{} was not written within the timeout", path.display());
}

/// A configured entry that nothing serves until someone asks for it.
fn staged_server_entry(name: &str, tool: &str) -> String {
    let command = json_string(env!("CARGO_BIN_EXE_mcp-fake-server"));
    format!(
        r#""{name}": {{ "command": {command}, "args": ["--name", "{name}", "--tool", "{tool}"] }}"#
    )
}

/// A `serve: true` entry whose backend exits on its own shortly after starting.
fn crashing_server_entry(name: &str, tool: &str, exit_after_ms: u64, restart: bool) -> String {
    let command = json_string(env!("CARGO_BIN_EXE_mcp-fake-server"));
    let policy = if restart {
        r#", "restart": "on-failure""#
    } else {
        ""
    };
    format!(
        r#""{name}": {{ "command": {command}, "args": ["--name", "{name}", "--tool", "{tool}", "--exit-after-ms", "{exit_after_ms}"], "serve": true{policy} }}"#
    )
}

/// The pid the daemon recorded, so a test can prove nothing was restarted.
fn daemon_pid(sandbox: &Sandbox) -> u64 {
    let text = std::fs::read_to_string(sandbox.state_dir().join("daemon.json"))
        .expect("the daemon writes a state file");
    let state: Value = serde_json::from_str(&text).expect("the state file is JSON");
    state["pid"].as_u64().expect("the state file records a pid")
}

/// Wait for the daemon log to contain `needle`.
fn wait_for_log(state_dir: &std::path::Path, needle: &str, timeout: Duration) -> String {
    let path = state_dir.join("mcp-ctl.log");
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(&path)
            && text.contains(needle)
        {
            return text;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    panic!("the log never mentioned {needle:?}:\n{text}");
}

#[test]
fn a_server_starts_and_stops_without_restarting_the_hub() {
    let sandbox = Sandbox::new("hub-lifecycle");
    sandbox.mcp_json(&mcp_json_with(&[
        fake_server_entry("alpha", &[]),
        staged_server_entry("beta", "beta_echo"),
    ]));
    let daemon = Daemon::start(sandbox);
    let pid_before = daemon_pid(&daemon.sandbox);

    // Only the served server is up.
    let tools = tools_at(daemon.hub_port);
    assert!(tools.contains(&"echo".to_string()), "{tools:?}");
    assert!(!tools.contains(&"beta_echo".to_string()), "{tools:?}");

    let start = daemon.sandbox.run(&["server", "start", "beta"]);
    assert!(
        start.status.success(),
        "{}",
        String::from_utf8_lossy(&start.stderr)
    );
    let stdout = String::from_utf8_lossy(&start.stdout).to_string();
    assert!(stdout.contains("started 'beta'"), "{stdout}");

    // Published before the reply arrives, so this needs no polling.
    let tools = tools_at(daemon.hub_port);
    assert!(tools.contains(&"beta_echo".to_string()), "{tools:?}");
    assert!(tools.contains(&"echo".to_string()), "{tools:?}");

    // The server that was already up never noticed.
    let echo = daemon.call_tool("echo");
    assert_eq!(echo.status, 200, "{}", echo.body);

    let stop = daemon.sandbox.run(&["server", "stop", "beta"]);
    assert!(
        stop.status.success(),
        "{}",
        String::from_utf8_lossy(&stop.stderr)
    );
    let tools = tools_at(daemon.hub_port);
    assert!(!tools.contains(&"beta_echo".to_string()), "{tools:?}");
    assert!(tools.contains(&"echo".to_string()), "{tools:?}");
    let echo = daemon.call_tool("echo");
    assert_eq!(echo.status, 200, "{}", echo.body);

    // Restart is stop-then-start, and still leaves the hub and alpha alone.
    let restart = daemon.sandbox.run(&["server", "restart", "beta"]);
    assert!(
        restart.status.success(),
        "{}",
        String::from_utf8_lossy(&restart.stderr)
    );
    let tools = tools_at(daemon.hub_port);
    assert!(tools.contains(&"beta_echo".to_string()), "{tools:?}");

    assert_eq!(
        daemon_pid(&daemon.sandbox),
        pid_before,
        "the hub itself must not have been restarted"
    );

    // An unknown name is an error, not a silent no-op.
    let unknown = daemon.sandbox.run(&["server", "start", "nope"]);
    assert!(!unknown.status.success());
    let stderr = String::from_utf8_lossy(&unknown.stderr).to_string();
    assert!(stderr.contains("not in"), "{stderr}");
}

#[test]
fn status_reports_stopped_and_idle_servers() {
    let sandbox = Sandbox::new("hub-status-stopped");
    sandbox.mcp_json(&mcp_json_with(&[
        fake_server_entry("alpha", &[]),
        staged_server_entry("beta", "beta_echo"),
        staged_server_entry("gamma", "gamma_echo"),
        r#""disabled-idle": { "command": "true", "enabled": false }"#.to_string(),
    ]));
    let daemon = Daemon::start_with(
        sandbox,
        &[
            "up",
            "-d",
            "--no-tunnel",
            "--no-auth",
            "--port=0",
            "alpha",
            "beta",
        ],
    );

    let stop = daemon.sandbox.run(&["server", "stop", "beta"]);
    assert!(
        stop.status.success(),
        "{}",
        String::from_utf8_lossy(&stop.stderr)
    );

    let status = daemon.sandbox.run(&["status"]);
    let text = String::from_utf8_lossy(&status.stdout).to_string();
    assert!(text.contains("alpha (3 tools)"), "{text}");
    // Stopped on purpose, which must not read like a crash.
    assert!(text.contains("beta (stopped)"), "{text}");
    assert!(!text.contains("(exited)"), "{text}");
    // Configured, enabled, and never served by this daemon.
    assert!(text.contains("Idle:"), "{text}");
    assert!(text.contains("gamma"), "{text}");
    assert!(!text.contains("disabled-idle"), "{text}");
}

#[test]
fn a_crashing_server_comes_back_when_the_profile_asks_for_it() {
    let sandbox = Sandbox::new("hub-restart-policy");
    sandbox.mcp_json(&mcp_json_with(&[
        fake_server_entry("alpha", &[]),
        crashing_server_entry("flappy", "flappy_echo", 2_000, true),
    ]));
    let daemon = Daemon::start(sandbox);

    // The crash is noticed and the backend is respawned, without a whole service restart.
    let log = wait_for_log(
        &daemon.sandbox.state_dir(),
        "Restarted 'flappy'",
        Duration::from_secs(30),
    );
    assert!(log.contains("no longer served"), "{log}");
    assert!(log.contains("Restarting 'flappy' in 1s"), "{log}");
    // The healthy server kept serving through all of it.
    assert!(tools_at(daemon.hub_port).contains(&"echo".to_string()));
}

#[test]
fn a_crashing_server_without_the_policy_stays_down() {
    let sandbox = Sandbox::new("hub-no-restart-policy");
    sandbox.mcp_json(&mcp_json_with(&[
        fake_server_entry("alpha", &[]),
        crashing_server_entry("flappy", "flappy_echo", 1_500, false),
    ]));
    let daemon = Daemon::start(sandbox);

    let log = wait_for_log(
        &daemon.sandbox.state_dir(),
        "no longer served",
        Duration::from_secs(30),
    );
    assert!(!log.contains("Restarting 'flappy'"), "{log}");
    // Its tools are gone; the others are not.
    let tools = tools_at(daemon.hub_port);
    assert!(!tools.contains(&"flappy_echo".to_string()), "{tools:?}");
    assert!(tools.contains(&"echo".to_string()), "{tools:?}");
}

/// A `mcpServers` entry value that runs the fake MCP server, ready to be customized.
fn fake_server_value(name: &str, extra_args: &[&str]) -> Value {
    let mut args = vec![json!("--name"), json!(name)];
    for argument in extra_args {
        args.push(json!(argument));
    }
    json!({
        "command": env!("CARGO_BIN_EXE_mcp-fake-server"),
        "args": args,
        "serve": true
    })
}

/// A complete profile fragment with the given server entries.
fn mcp_json_entries(entries: &[(&str, Value)]) -> String {
    let servers: serde_json::Map<String, Value> = entries
        .iter()
        .map(|(name, value)| ((*name).to_string(), value.clone()))
        .collect();
    json!({ "mcpServers": servers }).to_string()
}

fn catalog_call(daemon: &Daemon, arguments: Value) -> Value {
    daemon
        .post(json!({
            "jsonrpc": "2.0",
            "id": 40,
            "method": "tools/call",
            "params": { "name": "mcp_ctl_servers", "arguments": arguments }
        }))
        .json()
}

#[test]
fn tool_descriptions_and_hub_instructions_advertise_each_server() {
    let sandbox = Sandbox::new("hub-advertise");
    let mut described = fake_server_value(
        "described",
        &[
            "--instructions",
            "# Heading\nDo things with stuff\nmore detail",
            "--title",
            "Described Backend",
        ],
    );
    described["description"] = json!("Short configured summary");
    described["prefix"] = json!("dsc");
    let baseline = fake_server_value("baseline", &["--instructions", "# Only Title"]);
    let titled = fake_server_value("titled", &["--title", "Nice Title"]);
    let multiline = fake_server_value(
        "multiline",
        &[
            "--instructions",
            "First line summary\nSecond line instructions",
        ],
    );
    let bare = fake_server_value("bare", &["--bare-tool", "bare_tool"]);
    sandbox.mcp_json(&mcp_json_entries(&[
        ("described", described),
        ("baseline", baseline),
        ("titled", titled),
        ("multiline", multiline),
        ("bare", bare),
    ]));
    let daemon = Daemon::start(sandbox);

    let initialize = daemon
        .post(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-06-18" }
        }))
        .json();
    let instructions = initialize["result"]["instructions"]
        .as_str()
        .expect("hub instructions are present")
        .to_string();
    assert!(
        instructions.starts_with(
            "MCP hub serving 5 server(s): bare (4 tool(s)), baseline (3 tool(s)), described (3 tool(s), prefix: dsc_), multiline (3 tool(s)), titled (3 tool(s)). Tool descriptions start with [server]; call mcp_ctl_servers for server details and usage instructions."
        ),
        "{instructions}"
    );
    assert!(
        instructions.contains(
            "- described (running, 3 tool(s), prefix: dsc_): Short configured summary (full instructions via mcp_ctl_servers)"
        ),
        "{instructions}"
    );
    assert!(
        instructions.contains(
            "- multiline (running, 3 tool(s)): First line summary (full instructions via mcp_ctl_servers)"
        ),
        "{instructions}"
    );
    assert!(
        instructions.contains("- titled (running, 3 tool(s)): Nice Title"),
        "{instructions}"
    );
    assert!(
        instructions.contains("- baseline (running, 3 tool(s)): Only Title"),
        "{instructions}"
    );
    assert!(
        instructions.contains("- bare (running, 4 tool(s)): Tools: bare_tool, echo, fail, slow"),
        "{instructions}"
    );

    let discover = daemon
        .post(json!({ "jsonrpc": "2.0", "id": 2, "method": "server/discover" }))
        .json();
    assert_eq!(discover["result"]["instructions"], json!(instructions));

    let listing = daemon
        .post(json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }))
        .json();
    let definitions = listing["result"]["tools"].as_array().unwrap();
    let description = |name: &str| {
        definitions
            .iter()
            .find(|tool| tool["name"] == json!(name))
            .and_then(|tool| tool["description"].as_str())
            .map(str::to_string)
            .unwrap_or_else(|| panic!("missing tool {name}"))
    };
    assert_eq!(description("dsc_echo"), "[described] echoes its arguments");
    assert_eq!(description("bare_tool"), "[bare]");

    let roster = catalog_call(&daemon, json!({}));
    let servers = roster["result"]["structuredContent"]["servers"]
        .as_array()
        .unwrap();
    let entry = |name: &str| {
        servers
            .iter()
            .find(|server| server["name"] == json!(name))
            .unwrap_or_else(|| panic!("missing roster entry {name}"))
    };
    assert_eq!(
        entry("described")["summary"],
        json!("Short configured summary")
    );
    assert_eq!(entry("described")["has_instructions"], json!(true));
    assert_eq!(entry("baseline")["summary"], json!("Only Title"));
    assert_eq!(entry("titled")["summary"], json!("Nice Title"));
    assert_eq!(entry("multiline")["summary"], json!("First line summary"));
    assert_eq!(
        entry("bare")["summary"],
        json!("Tools: bare_tool, echo, fail, slow")
    );
    assert!(
        roster["result"]["structuredContent"]
            .get("start_hint")
            .is_none()
    );
    let roster_text = roster["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        roster_text.contains("(full instructions: pass server=\"described\")"),
        "{roster_text}"
    );
    assert!(
        roster_text.contains("(full instructions: pass server=\"multiline\")"),
        "{roster_text}"
    );
    assert!(
        !roster_text.contains("pass server=\"bare\""),
        "{roster_text}"
    );

    let detail = catalog_call(&daemon, json!({ "server": "described" }));
    let structured = &detail["result"]["structuredContent"];
    assert_eq!(
        structured["instructions"],
        json!("# Heading\nDo things with stuff\nmore detail")
    );
    assert_eq!(structured["description"], json!("Short configured summary"));
    assert_eq!(
        structured["serverInfo"]["title"],
        json!("Described Backend")
    );
    assert_eq!(
        structured["tools"],
        json!(["dsc_echo", "dsc_fail", "dsc_slow"])
    );
    assert!(structured.get("start_command").is_none());
    let text = detail["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(text.contains("# Heading"), "{text}");
    assert!(text.contains("more detail"), "{text}");

    let multiline_detail = catalog_call(&daemon, json!({ "server": "multiline" }));
    assert_eq!(
        multiline_detail["result"]["structuredContent"]["instructions"],
        json!("First line summary\nSecond line instructions")
    );
    let text = multiline_detail["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(text.contains("Second line instructions"), "{text}");
}

#[test]
fn single_line_long_instructions_are_capped_and_trigger_the_full_instructions_note() {
    let sandbox = Sandbox::new("hub-long-instructions");
    let long = "x".repeat(200);
    let verbose = fake_server_value("verbose", &["--instructions", &long]);
    sandbox.mcp_json(&mcp_json_entries(&[("verbose", verbose)]));
    let daemon = Daemon::start(sandbox);

    let initialize = daemon
        .post(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }))
        .json();
    let instructions = initialize["result"]["instructions"]
        .as_str()
        .expect("hub instructions are present");
    let bullet = instructions
        .lines()
        .find(|line| line.starts_with("- verbose"))
        .unwrap_or_else(|| panic!("missing verbose bullet: {instructions}"));
    let detail = bullet
        .strip_prefix("- verbose (running, 3 tool(s)): ")
        .unwrap_or_else(|| panic!("unexpected verbose bullet: {bullet}"));
    let (summary, note) = detail
        .split_once(" (full instructions via mcp_ctl_servers)")
        .unwrap_or_else(|| panic!("missing full instructions note: {bullet}"));
    assert_eq!(summary.chars().count(), 160);
    assert_eq!(summary, format!("{}...", "x".repeat(157)));
    assert!(note.is_empty(), "{bullet}");

    let roster = catalog_call(&daemon, json!({}));
    let roster_text = roster["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        roster_text.contains("(full instructions: pass server=\"verbose\")"),
        "{roster_text}"
    );
}

#[test]
fn editing_prefix_while_running_keeps_the_catalog_in_step_until_restart() {
    let sandbox = Sandbox::new("hub-prefix-live");
    let mut alpha = fake_server_value("alpha", &["--tool", "alpha_echo"]);
    sandbox.mcp_json(&mcp_json_entries(&[("alpha", alpha.clone())]));
    let daemon = Daemon::start(sandbox);

    let tools = tools_at(daemon.hub_port);
    assert!(tools.contains(&"alpha_echo".to_string()), "{tools:?}");
    alpha["prefix"] = json!("px");
    daemon
        .sandbox
        .mcp_json(&mcp_json_entries(&[("alpha", alpha.clone())]));
    // Any lifecycle command reloads the profile catalogue before acting; alpha is
    // already running, so the start refusal still exercises that reload.
    let reload = daemon.sandbox.run(&["server", "start", "alpha"]);
    assert!(!reload.status.success());
    let stderr = String::from_utf8_lossy(&reload.stderr);
    assert!(stderr.contains("already running"), "{stderr}");

    let tools = tools_at(daemon.hub_port);
    assert!(tools.contains(&"alpha_echo".to_string()), "{tools:?}");
    assert!(!tools.contains(&"px_alpha_echo".to_string()), "{tools:?}");
    let initialize = daemon
        .post(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }))
        .json();
    let instructions = initialize["result"]["instructions"]
        .as_str()
        .expect("hub instructions are present");
    assert!(
        instructions.contains("- alpha (running, 3 tool(s)): "),
        "{instructions}"
    );
    assert!(!instructions.contains("px_"), "{instructions}");
    let roster = catalog_call(&daemon, json!({}));
    let alpha_entry = roster["result"]["structuredContent"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|server| server["name"] == json!("alpha"))
        .unwrap();
    assert_eq!(alpha_entry["prefix"], Value::Null);
    let roster_text = roster["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!roster_text.contains("px_"), "{roster_text}");

    let restart = daemon.sandbox.run(&["server", "restart", "alpha"]);
    assert!(
        restart.status.success(),
        "{}",
        String::from_utf8_lossy(&restart.stderr)
    );
    let tools = tools_at(daemon.hub_port);
    assert!(tools.contains(&"px_alpha_echo".to_string()), "{tools:?}");
    assert!(!tools.contains(&"alpha_echo".to_string()), "{tools:?}");
    let initialize = daemon
        .post(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": {}
        }))
        .json();
    let instructions = initialize["result"]["instructions"]
        .as_str()
        .expect("hub instructions are present");
    assert!(
        instructions.contains("- alpha (running, 3 tool(s), prefix: px_): "),
        "{instructions}"
    );
    let roster = catalog_call(&daemon, json!({}));
    let alpha_entry = roster["result"]["structuredContent"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|server| server["name"] == json!("alpha"))
        .unwrap();
    assert_eq!(alpha_entry["prefix"], json!("px"));
    let roster_text = roster["result"]["content"][0]["text"].as_str().unwrap();
    assert!(roster_text.contains("prefix: px_"), "{roster_text}");
}

#[test]
fn stopped_removed_and_disabled_servers_disappear_after_a_lifecycle_reload() {
    let sandbox = Sandbox::new("hub-catalog-removal");
    let alpha = fake_server_value("alpha", &["--tool", "alpha_echo"]);
    let mut beta = fake_server_value("beta", &["--tool", "beta_echo"]);
    beta["serve"] = json!(false);
    let mut gamma = fake_server_value("gamma", &["--tool", "gamma_echo"]);
    gamma["serve"] = json!(false);
    sandbox.mcp_json(&mcp_json_entries(&[
        ("alpha", alpha.clone()),
        ("beta", beta.clone()),
        ("gamma", gamma.clone()),
    ]));
    let daemon = Daemon::start(sandbox);

    for name in ["beta", "gamma"] {
        let start = daemon.sandbox.run(&["server", "start", name]);
        assert!(
            start.status.success(),
            "{}",
            String::from_utf8_lossy(&start.stderr)
        );
    }
    let initialize = daemon
        .post(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }))
        .json();
    let instructions = initialize["result"]["instructions"]
        .as_str()
        .expect("hub instructions are present");
    assert!(instructions.contains("beta"), "{instructions}");
    assert!(instructions.contains("gamma"), "{instructions}");

    // Remove beta from the profile entirely and disable gamma.
    gamma["enabled"] = json!(false);
    daemon.sandbox.mcp_json(&mcp_json_entries(&[
        ("alpha", alpha.clone()),
        ("gamma", gamma.clone()),
    ]));
    for name in ["beta", "gamma"] {
        let stop = daemon.sandbox.run(&["server", "stop", name]);
        assert!(
            stop.status.success(),
            "{}",
            String::from_utf8_lossy(&stop.stderr)
        );
    }

    let initialize = daemon
        .post(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": {}
        }))
        .json();
    let instructions = initialize["result"]["instructions"]
        .as_str()
        .expect("hub instructions are present");
    assert!(
        instructions.starts_with("MCP hub serving 1 server(s): alpha (3 tool(s))."),
        "{instructions}"
    );
    assert!(!instructions.contains("beta"), "{instructions}");
    assert!(!instructions.contains("gamma"), "{instructions}");

    let roster = catalog_call(&daemon, json!({}));
    let servers = roster["result"]["structuredContent"]["servers"]
        .as_array()
        .unwrap();
    assert_eq!(servers.len(), 1, "{servers:?}");
    assert_eq!(servers[0]["name"], json!("alpha"));
    let roster_text = roster["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!roster_text.contains("beta"), "{roster_text}");
    assert!(!roster_text.contains("gamma"), "{roster_text}");
    for hidden in ["beta", "gamma"] {
        let detail = catalog_call(&daemon, json!({ "server": hidden }));
        assert_eq!(detail["result"]["isError"], json!(true), "{detail}");
        let text = detail["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains(&format!("Unknown server '{hidden}'")),
            "{text}"
        );
    }

    let status = daemon.sandbox.run(&["status"]);
    let status_text = String::from_utf8_lossy(&status.stdout);
    assert!(status_text.contains("beta (stopped)"), "{status_text}");
    assert!(status_text.contains("gamma (stopped)"), "{status_text}");
    assert!(!status_text.contains("Idle:"), "{status_text}");
}

#[test]
fn catalog_tool_renames_backend_collisions_and_is_excluded_from_tool_counts() {
    let sandbox = Sandbox::new("hub-catalog-collision");
    sandbox.mcp_json(&mcp_json_with(&[fake_server_entry(
        "alpha",
        &["--tool", "mcp_ctl_servers"],
    )]));
    let daemon = Daemon::start(sandbox);

    let listing = daemon
        .post(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .json();
    let definitions = listing["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = definitions
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert!(names.contains(&"mcp_ctl_servers"), "{names:?}");
    assert!(names.contains(&"alpha_mcp_ctl_servers"), "{names:?}");
    let builtin = definitions
        .iter()
        .find(|tool| tool["name"] == json!("mcp_ctl_servers"))
        .unwrap();
    assert!(
        builtin["description"]
            .as_str()
            .unwrap()
            .starts_with("[mcp-ctl]"),
        "{builtin}"
    );
    let renamed = definitions
        .iter()
        .find(|tool| tool["name"] == json!("alpha_mcp_ctl_servers"))
        .unwrap();
    assert_eq!(
        renamed["description"],
        json!("[alpha] echoes its arguments")
    );

    let roster = catalog_call(&daemon, json!({}));
    assert_eq!(
        roster["result"]["structuredContent"]["servers"][0]["tool_count"],
        json!(3)
    );
    let forwarded = daemon.call_tool("alpha_mcp_ctl_servers").json();
    let text = forwarded["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(text.contains("echo:"), "{text}");

    let status = daemon.sandbox.run(&["status", "--json"]);
    assert!(status.status.success());
    let parsed: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(parsed["status"]["total_tools"], json!(3));
}

#[test]
fn catalog_tool_can_be_disabled() {
    let sandbox = Sandbox::new("hub-catalog-disabled");
    sandbox.mcp_json(&mcp_json_with(&[fake_server_entry(
        "alpha",
        &["--tool", "mcp_ctl_servers"],
    )]));
    sandbox.config_json(r#"{ "server": { "catalog_tool": false } }"#);
    let daemon = Daemon::start(sandbox);

    let tools = tools_at(daemon.hub_port);
    assert!(tools.contains(&"mcp_ctl_servers".to_string()), "{tools:?}");
    assert_eq!(tools.len(), 3, "{tools:?}");

    let listing = daemon
        .post(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .json();
    let definitions = listing["result"]["tools"].as_array().unwrap();
    let definition = definitions
        .iter()
        .find(|tool| tool["name"] == json!("mcp_ctl_servers"))
        .unwrap();
    assert_eq!(
        definition["description"],
        json!("[alpha] echoes its arguments")
    );

    let call = daemon
        .post(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "mcp_ctl_servers",
                "arguments": { "server": "alpha" }
            }
        }))
        .json();
    assert!(call["result"].get("structuredContent").is_none(), "{call}");
    let text = call["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("echo:"), "{text}");
}

#[test]
fn local_hub_advertises_idle_and_stopped_servers_without_leaking_config() {
    let sandbox = Sandbox::new("hub-local-privacy");
    let secret_cwd = sandbox.dir.join("secret-cwd-marker");
    std::fs::create_dir_all(&secret_cwd).unwrap();
    let mut alpha = fake_server_value("alpha", &["--tool", "alpha_echo", "secret-arg-marker"]);
    alpha["cwd"] = json!(secret_cwd.to_string_lossy());
    alpha["env"] = json!({ "SECRET_ENV_MARKER": "secret-env-value-marker" });
    alpha["description"] = json!("Alpha service");
    let mut beta = fake_server_value("beta", &["--tool", "beta_echo"]);
    beta["serve"] = json!(false);
    beta["description"] = json!("Beta service");
    beta["prefix"] = json!("b");
    let gamma = json!({
        "url": "http://127.0.0.1:9/secret-url-marker",
        "serve": false,
        "description": "Gamma remote"
    });
    let disabled = json!({
        "command": "true",
        "enabled": false,
        "description": "Disabled hidden entry"
    });
    sandbox.mcp_json(&mcp_json_entries(&[
        ("alpha", alpha),
        ("beta", beta),
        ("gamma", gamma),
        ("disabled", disabled),
    ]));
    let daemon = Daemon::start(sandbox);

    let initialize = daemon
        .post(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }))
        .json();
    let instructions = initialize["result"]["instructions"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        instructions.starts_with(
            "MCP hub serving 1 server(s): alpha (3 tool(s)); idle: beta, gamma. Tool descriptions start with [server]; call mcp_ctl_servers for server details and usage instructions."
        ),
        "{instructions}"
    );
    assert!(
        instructions.contains(
            "- beta (idle, prefix: b_): Beta service — start locally with: mcp-ctl server start beta"
        ),
        "{instructions}"
    );
    assert!(
        instructions.contains(
            "- gamma (idle): Gamma remote — start locally with: mcp-ctl server start gamma"
        ),
        "{instructions}"
    );
    assert!(!instructions.contains("disabled"), "{instructions}");

    let roster = catalog_call(&daemon, json!({}));
    assert_eq!(
        roster["result"]["structuredContent"]["start_hint"],
        json!("Start an idle or stopped server locally with: mcp-ctl server start <name>")
    );
    let servers = roster["result"]["structuredContent"]["servers"]
        .as_array()
        .unwrap();
    let status = |name: &str| {
        servers
            .iter()
            .find(|server| server["name"] == json!(name))
            .unwrap()["status"]
            .clone()
    };
    assert_eq!(status("alpha"), json!("running"));
    assert_eq!(status("beta"), json!("idle"));
    assert_eq!(status("gamma"), json!("idle"));

    let alpha_detail = catalog_call(&daemon, json!({ "server": "alpha" }));
    let beta_detail = catalog_call(&daemon, json!({ "server": "beta" }));
    let gamma_detail = catalog_call(&daemon, json!({ "server": "gamma" }));
    let visible = format!(
        "{}\n{}\n{}\n{}\n{}",
        serde_json::to_string(&initialize).unwrap(),
        serde_json::to_string(&roster).unwrap(),
        serde_json::to_string(&alpha_detail).unwrap(),
        serde_json::to_string(&beta_detail).unwrap(),
        serde_json::to_string(&gamma_detail).unwrap(),
    );
    for marker in [
        "SECRET_ENV_MARKER",
        "secret-env-value-marker",
        "secret-arg-marker",
        "secret-url-marker",
        "secret-cwd-marker",
        "\"command\"",
        "\"args\"",
        "\"url\"",
        "\"cwd\"",
        "\"env\"",
    ] {
        assert!(!visible.contains(marker), "leaked {marker}: {visible}");
    }
    assert_eq!(
        gamma_detail["result"]["structuredContent"]["status"],
        json!("idle")
    );
    assert_eq!(
        gamma_detail["result"]["structuredContent"]["start_command"],
        json!("mcp-ctl server start gamma")
    );

    // Starting an idle server updates the live catalogue without restarting the hub.
    let start = daemon.sandbox.run(&["server", "start", "beta"]);
    assert!(
        start.status.success(),
        "{}",
        String::from_utf8_lossy(&start.stderr)
    );
    let instructions = daemon
        .post(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": {}
        }))
        .json()["result"]["instructions"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        instructions.starts_with(
            "MCP hub serving 2 server(s): alpha (3 tool(s)), beta (3 tool(s), prefix: b_); idle: gamma."
        ),
        "{instructions}"
    );
    assert!(
        instructions.contains("- beta (running, 3 tool(s), prefix: b_): Beta service"),
        "{instructions}"
    );
    let roster = catalog_call(&daemon, json!({}));
    let servers = roster["result"]["structuredContent"]["servers"]
        .as_array()
        .unwrap();
    let beta = servers
        .iter()
        .find(|server| server["name"] == json!("beta"))
        .unwrap();
    assert_eq!(beta["status"], json!("running"));
    assert_eq!(beta["tool_count"], json!(3));

    // Stopping it moves it to "stopped" with a local start hint.
    let stop = daemon.sandbox.run(&["server", "stop", "beta"]);
    assert!(
        stop.status.success(),
        "{}",
        String::from_utf8_lossy(&stop.stderr)
    );
    let instructions = daemon
        .post(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "initialize",
            "params": {}
        }))
        .json()["result"]["instructions"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        instructions.starts_with(
            "MCP hub serving 1 server(s): alpha (3 tool(s)); idle: gamma; stopped: beta."
        ),
        "{instructions}"
    );
    assert!(
        instructions.contains(
            "- beta (stopped, prefix: b_): Beta service — start locally with: mcp-ctl server start beta"
        ),
        "{instructions}"
    );
    let roster = catalog_call(&daemon, json!({}));
    let servers = roster["result"]["structuredContent"]["servers"]
        .as_array()
        .unwrap();
    let beta = servers
        .iter()
        .find(|server| server["name"] == json!("beta"))
        .unwrap();
    assert_eq!(beta["status"], json!("stopped"));
    assert_eq!(beta["tool_count"], json!(0));
    let detail = catalog_call(&daemon, json!({ "server": "beta" }));
    assert_eq!(
        detail["result"]["structuredContent"]["start_command"],
        json!("mcp-ctl server start beta")
    );
}

#[test]
fn authenticated_hub_hides_idle_and_stopped_servers_from_clients() {
    let sandbox = Sandbox::new("hub-exposed-privacy");
    let mut alpha = fake_server_value("alpha", &["--tool", "alpha_echo"]);
    alpha["description"] = json!("Alpha service");
    let mut beta = fake_server_value("beta", &["--tool", "beta_echo"]);
    beta["serve"] = json!(false);
    beta["description"] = json!("Beta service");
    let mut gamma = fake_server_value("gamma", &["--tool", "gamma_echo"]);
    gamma["description"] = json!("Gamma service");
    sandbox.mcp_json(&mcp_json_entries(&[
        ("alpha", alpha),
        ("beta", beta),
        ("gamma", gamma),
    ]));
    sandbox.config_json(
        r#"{ "auth": { "bearer_token": { "source": "env", "name": "MCP_CTL_TEST_TOKEN" } } }"#,
    );
    sandbox.env_file("MCP_CTL_TEST_TOKEN=0123456789abcdef\n");
    let daemon = Daemon::start_with(sandbox, &["up", "-d", "--no-tunnel", "--port=0"]);
    let token = "Bearer 0123456789abcdef";

    let stop = daemon.sandbox.run(&["server", "stop", "gamma"]);
    assert!(
        stop.status.success(),
        "{}",
        String::from_utf8_lossy(&stop.stderr)
    );

    let request = |body: Value| {
        daemon.request(
            "POST",
            "/mcp",
            Some(body.to_string()),
            &[("Authorization", token)],
        )
    };

    let initialize = request(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {}
    }))
    .json();
    let instructions = initialize["result"]["instructions"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        instructions.starts_with(
            "MCP hub serving 1 server(s): alpha (3 tool(s)). Tool descriptions start with [server]; call mcp_ctl_servers for server details and usage instructions."
        ),
        "{instructions}"
    );
    assert!(instructions.contains("- alpha (running, 3 tool(s)): Alpha service"));
    for hidden in ["beta", "gamma", "idle", "stopped", "mcp-ctl server start"] {
        assert!(!instructions.contains(hidden), "{instructions}");
    }

    let roster = request(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "mcp_ctl_servers", "arguments": {} }
    }))
    .json();
    let servers = roster["result"]["structuredContent"]["servers"]
        .as_array()
        .unwrap();
    assert_eq!(servers.len(), 1, "{servers:?}");
    assert_eq!(servers[0]["name"], json!("alpha"));
    assert_eq!(servers[0]["status"], json!("running"));
    assert!(
        roster["result"]["structuredContent"]
            .get("start_hint")
            .is_none()
    );
    let roster_text = roster["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !roster_text.contains("mcp-ctl server start"),
        "{roster_text}"
    );
    assert!(!roster_text.contains("beta"), "{roster_text}");
    assert!(!roster_text.contains("gamma"), "{roster_text}");

    for hidden in ["beta", "gamma"] {
        let detail = request(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "mcp_ctl_servers", "arguments": { "server": hidden } }
        }))
        .json();
        assert_eq!(detail["result"]["isError"], json!(true), "{detail}");
        let text = detail["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains(&format!("Unknown server '{hidden}'")),
            "{text}"
        );
        assert!(text.contains("Available servers: alpha"), "{text}");
    }

    let alpha_detail = request(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": "mcp_ctl_servers", "arguments": { "server": "alpha" } }
    }))
    .json();
    assert!(
        alpha_detail["result"]["structuredContent"]
            .get("start_command")
            .is_none()
    );
}
