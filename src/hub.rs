//! The MCP hub: it speaks MCP over stdio to each backend server and multiplexes
//! their tools onto a single endpoint.
//!
//! Concurrency contract: every backend owns its own mutex, so a slow tool call on
//! one server never blocks another. Locks are taken one at a time — the routing map
//! is read and released before a backend is locked — which keeps this deadlock-free.

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use crate::oauth;
use crate::platform;
use crate::remote::RemoteServer;
use crate::servers::{McpServer, ToolFilter};

/// Revisions mcp-ctl speaks over the `initialize` handshake, newest first.
pub const HANDSHAKE_PROTOCOL_VERSIONS: &[&str] =
    &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
/// Revisions that use the stateless per-request envelope. Every request is answered
/// on its own, without a session, so those clients are served as well.
pub const MODERN_PROTOCOL_VERSIONS: &[&str] = &["2026-07-28"];

/// JSON-RPC error codes used by the hub.
pub mod errors {
    pub const PARSE_ERROR: i64 = -32700;
    pub const INVALID_REQUEST: i64 = -32600;
    pub const METHOD_NOT_FOUND: i64 = -32601;
    pub const INVALID_PARAMS: i64 = -32602;
    pub const INTERNAL_ERROR: i64 = -32603;
    /// Backend failures that are not JSON-RPC errors (timeouts, dead processes).
    pub const SERVER_ERROR: i64 = -32000;
}

/// Name of the built-in read-only catalog tool published by the hub.
pub const CATALOG_TOOL_NAME: &str = "mcp_ctl_servers";

/// The built-in catalog tool's definition, as returned by `tools/list`.
fn catalog_tool_definition() -> Value {
    json!({
        "name": CATALOG_TOOL_NAME,
        "description": "[mcp-ctl] List MCP servers served by this hub, their status, tool counts, and usage instructions. Pass `server` to inspect one server's full instructions and published tools.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "server": {
                    "type": "string",
                    "description": "Optional server name to inspect its full instructions and published tools."
                }
            },
            "additionalProperties": false
        },
        "annotations": {
            "title": "List MCP servers",
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        }
    })
}

/// Capture the `initialize` result metadata the hub advertises to clients.
pub(crate) fn handshake_metadata(result: &Value) -> (Option<String>, Option<Value>) {
    let instructions = result
        .get("instructions")
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty())
        .map(str::to_string);
    let server_info = result
        .get("serverInfo")
        .filter(|value| value.is_object())
        .cloned();
    (instructions, server_info)
}

/// Can we speak this revision at all?
pub fn protocol_version_supported(version: &str) -> bool {
    HANDSHAKE_PROTOCOL_VERSIONS.contains(&version) || MODERN_PROTOCOL_VERSIONS.contains(&version)
}

/// Echo the revision the client asked for when we know it, otherwise counter-offer
/// the newest one we do speak; the client decides whether to continue.
pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    let requested = requested.unwrap_or_default();
    for known in HANDSHAKE_PROTOCOL_VERSIONS
        .iter()
        .chain(MODERN_PROTOCOL_VERSIONS)
    {
        if *known == requested {
            return known;
        }
    }
    HANDSHAKE_PROTOCOL_VERSIONS[0]
}

fn server_info() -> Value {
    json!({ "name": "mcp-ctl", "version": env!("CARGO_PKG_VERSION") })
}

fn capabilities() -> Value {
    json!({ "tools": { "listChanged": false } })
}

fn rpc_result(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_error(id: Value, code: i64, message: String) -> Value {
    rpc_error_with_data(id, code, message, None)
}

fn rpc_error_with_data(id: Value, code: i64, message: String, data: Option<Value>) -> Value {
    let mut error = json!({ "code": code, "message": message });
    if let Some(data) = data
        && let Some(object) = error.as_object_mut()
    {
        object.insert("data".to_string(), data);
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": error })
}

/// A JSON-RPC error returned by a backend, kept structured so that the original
/// code and data reach the client instead of a generic wrapper.
#[derive(Debug)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    pub data: Option<Value>,
}

impl fmt::Display for JsonRpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "backend error {}: {}", self.code, self.message)
    }
}

impl std::error::Error for JsonRpcError {}

/// How long to wait for a backend: starting it up, and finishing one tool call.
#[derive(Clone, Copy, Debug)]
pub struct BackendTimeouts {
    pub handshake: Duration,
    /// `None` waits as long as the tool takes.
    pub tool: Option<Duration>,
}

impl BackendTimeouts {
    /// A backend that cannot complete `initialize` in this long is not usable.
    pub const DEFAULT_HANDSHAKE: Duration = Duration::from_secs(30);
}

/// The name a tool is exposed under.
///
/// A configured prefix always applies. Without one, a name that is already taken
/// gets the server name prepended, and if that is taken too we keep looking, so a
/// tool is never silently dropped.
fn exposed_tool_name<F>(server: &str, prefix: Option<&str>, tool: &str, taken: F) -> String
where
    F: Fn(&str) -> bool,
{
    let base = match prefix {
        Some(prefix) => format!("{prefix}_{tool}"),
        None => tool.to_string(),
    };
    if !taken(&base) {
        return base;
    }

    let qualified = match prefix {
        Some(prefix) => format!("{server}_{prefix}_{tool}"),
        None => format!("{server}_{tool}"),
    };
    if !taken(&qualified) {
        return qualified;
    }

    // `taken` is a predicate over a finite map, so this always terminates.
    for attempt in 2.. {
        let candidate = format!("{qualified}_{attempt}");
        if !taken(&candidate) {
            return candidate;
        }
    }
    unreachable!("the loop above always returns")
}

/// A backend MCP server, spoken to over stdio.
pub struct ChildServer {
    name: String,
    child: Child,
    stdin: Option<ChildStdin>,
    rx: Arc<MessageQueue>,
    next_id: u64,
    tools: Vec<Value>,
    instructions: Option<String>,
    server_info: Option<Value>,
    /// Tool-call timeout; `None` waits as long as the tool takes.
    timeout: Option<Duration>,
    /// Messages dropped because nobody was draining the buffer. Reported if the
    /// server dies, so a chatty backend is visible instead of mysterious.
    dropped: Arc<AtomicU64>,
}

/// How many bytes of one backend's unsolicited output we buffer.
///
/// The bound used to be a message count, which put no ceiling on memory: 4096 lines
/// of screenshot-sized payload is gigabytes. A backend may keep one message of any
/// size while the queue is idle (that is what a response to an in-flight call looks
/// like), but everything queued behind it has to fit in this budget.
const MESSAGE_BUFFER_BYTES: usize = 16 * 1024 * 1024;

/// Longest single message accepted from a backend.
///
/// A tool result larger than this is refused instead of being allowed to grow the
/// daemon's memory without a bound. `take_snapshot` and friends are well below it.
const MAX_MESSAGE_BYTES: usize = 32 * 1024 * 1024;

/// Take a lock without letting one panicked thread poison the whole service.
fn mutex_lock<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn read_lock<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write_lock<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// One backend's stdout messages, bounded by bytes rather than by message count.
struct MessageQueue {
    state: Mutex<QueueState>,
    ready: Condvar,
    budget: usize,
}

#[derive(Default)]
struct QueueState {
    lines: VecDeque<String>,
    bytes: usize,
    closed: bool,
}

enum PushOutcome {
    Accepted,
    /// The queue is over budget, so the message was dropped.
    Dropped,
    /// The backend is being shut down; the reader should stop.
    Closed,
}

#[derive(Debug)]
enum RecvError {
    Timeout,
    Closed,
}

impl MessageQueue {
    fn new(budget: usize) -> Self {
        Self {
            state: Mutex::new(QueueState::default()),
            ready: Condvar::new(),
            budget,
        }
    }

    fn push(&self, line: String) -> PushOutcome {
        let mut state = mutex_lock(&self.state);
        if state.closed {
            return PushOutcome::Closed;
        }
        // An idle queue accepts one message even when it is larger than the budget:
        // dropping a response a caller is waiting for would turn a large tool result
        // into a timeout. Anything queued behind it has to fit.
        if !state.lines.is_empty() && state.bytes.saturating_add(line.len()) > self.budget {
            return PushOutcome::Dropped;
        }
        state.bytes = state.bytes.saturating_add(line.len());
        state.lines.push_back(line);
        self.ready.notify_one();
        PushOutcome::Accepted
    }

    fn close(&self) {
        mutex_lock(&self.state).closed = true;
        self.ready.notify_all();
    }

    fn recv(&self, timeout: Option<Duration>) -> Result<String, RecvError> {
        let mut state = mutex_lock(&self.state);
        let deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));
        loop {
            if let Some(line) = state.lines.pop_front() {
                state.bytes = state.bytes.saturating_sub(line.len());
                return Ok(line);
            }
            if state.closed {
                return Err(RecvError::Closed);
            }
            state = match deadline {
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(RecvError::Timeout);
                    }
                    self.ready
                        .wait_timeout(state, remaining)
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .0
                }
                None => self
                    .ready
                    .wait(state)
                    .unwrap_or_else(|poisoned| poisoned.into_inner()),
            };
        }
    }
}

/// What one call to `read_capped_line` found.
enum CappedLine {
    Line,
    /// The line was longer than the cap and has been discarded in full.
    TooLong,
    /// The pipe reached EOF.
    Eof,
}

/// Read one newline-terminated message, refusing to buffer more than `max` bytes.
///
/// An oversized line is discarded through its newline, so the next read starts at
/// the next message instead of in the middle of the oversized one.
fn read_capped_line<R: BufRead>(
    reader: &mut R,
    line: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<CappedLine> {
    line.clear();
    let mut limited = std::io::Read::take(&mut *reader, max as u64 + 1);
    let read = limited.read_until(b'\n', line)?;
    if read == 0 {
        return Ok(CappedLine::Eof);
    }
    if line.len() > max {
        if !line.ends_with(b"\n") {
            discard_line(reader)?;
        }
        // Do not keep a message-sized buffer around for the rest of the run.
        *line = Vec::new();
        return Ok(CappedLine::TooLong);
    }
    Ok(CappedLine::Line)
}

/// Consume everything up to and including the next newline.
fn discard_line<R: BufRead>(reader: &mut R) -> std::io::Result<()> {
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(());
        }
        if let Some(end) = available.iter().position(|byte| *byte == b'\n') {
            reader.consume(end + 1);
            return Ok(());
        }
        let length = available.len();
        reader.consume(length);
    }
}

impl ChildServer {
    /// Start a backend server and complete the MCP handshake.
    ///
    /// Any failure stops the process again: a server that cannot answer
    /// `initialize` would otherwise linger forever with nobody talking to it.
    pub fn spawn(
        name: &str,
        command: &str,
        args: &[String],
        cwd: Option<&Path>,
        env: &[(String, String)],
        env_clear: bool,
        timeouts: BackendTimeouts,
    ) -> Result<Self> {
        let mut cmd = Command::new(command);
        if env_clear {
            // The server definition asked for isolation: only `env` is visible.
            cmd.env_clear();
        }
        if let Some(cwd) = cwd {
            cmd.current_dir(cwd);
        }
        cmd.args(args)
            .envs(env.iter().cloned())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        // Own process group, so stopping the hub stops whatever this server spawned
        // (`npx` starts a `node` grandchild, for instance).
        platform::isolate_process_group(&mut cmd);

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn MCP server '{name}' ({command})"))?;

        let (stdin, stdout) = match (child.stdin.take(), child.stdout.take()) {
            (Some(stdin), Some(stdout)) => (stdin, stdout),
            _ => {
                let _ = platform::terminate(&mut child);
                bail!("failed to capture stdio of MCP server '{name}'");
            }
        };

        let queue = Arc::new(MessageQueue::new(MESSAGE_BUFFER_BYTES));
        let reader_queue = Arc::clone(&queue);
        let dropped = Arc::new(AtomicU64::new(0));
        let dropped_by_reader = Arc::clone(&dropped);
        let thread_name = format!("backend-{name}");
        if let Err(error) = std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                let mut line = Vec::new();
                loop {
                    match read_capped_line(&mut reader, &mut line, MAX_MESSAGE_BYTES) {
                        // EOF, or a read error: either way we are done here.
                        Ok(CappedLine::Eof) | Err(_) => break,
                        Ok(CappedLine::TooLong) => {
                            dropped_by_reader.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        Ok(CappedLine::Line) => {}
                    }
                    // Decoded lossily only when it is not valid UTF-8: one stray byte
                    // (a log line, a latin-1 filename) must not look like the server
                    // having exited. The JSON parse in `request` skips anything that
                    // is not a response.
                    let text = match String::from_utf8(std::mem::take(&mut line)) {
                        Ok(text) => text,
                        Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
                    };
                    match reader_queue.push(text) {
                        PushOutcome::Accepted => {}
                        PushOutcome::Dropped => {
                            dropped_by_reader.fetch_add(1, Ordering::Relaxed);
                        }
                        PushOutcome::Closed => break,
                    }
                }
                reader_queue.close();
            })
        {
            let _ = platform::terminate(&mut child);
            bail!("failed to start the reader thread for MCP server '{name}': {error}");
        }

        let mut server = Self {
            name: name.to_string(),
            child,
            stdin: Some(stdin),
            rx: queue,
            next_id: 1,
            tools: Vec::new(),
            instructions: None,
            server_info: None,
            timeout: timeouts.tool,
            dropped,
        };

        server.tools = match server.handshake(timeouts.handshake) {
            Ok(tools) => tools,
            Err(error) => {
                let _ = server.shutdown(Duration::from_millis(250));
                return Err(error.context(format!("MCP server '{name}' failed to start")));
            }
        };

        Ok(server)
    }

    /// Send a JSON-RPC request and wait for its response.
    ///
    /// Notifications and late responses to earlier calls are skipped, so a backend
    /// that chatters on stdout is tolerated rather than fatal.
    fn request(&mut self, method: &str, params: Value, timeout: Option<Duration>) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        self.write_line(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }))?;

        let deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));
        loop {
            let raw = self.recv(method, timeout, deadline)?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(mut message) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            if message.get("id") != Some(&json!(id)) {
                continue;
            }

            if let Some(error) = message.get("error") {
                return Err(anyhow::Error::new(JsonRpcError {
                    code: error
                        .get("code")
                        .and_then(Value::as_i64)
                        .unwrap_or(errors::SERVER_ERROR),
                    message: error
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("unspecified backend error")
                        .to_string(),
                    data: error.get("data").cloned(),
                }));
            }

            // Move the result out: a screenshot-sized payload is too large to copy
            // just to keep the envelope alive.
            return match message.get_mut("result").map(std::mem::take) {
                Some(result) => Ok(result),
                None => bail!(
                    "server '{}' answered '{method}' without a result",
                    self.name
                ),
            };
        }
    }

    /// Wait for the next line from the backend, honouring the request deadline.
    fn recv(
        &mut self,
        method: &str,
        timeout: Option<Duration>,
        deadline: Option<Instant>,
    ) -> Result<String> {
        let remaining = match deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(self.timed_out(method, timeout));
                }
                Some(remaining)
            }
            None => None,
        };

        match self.rx.recv(remaining) {
            Ok(line) => Ok(line),
            Err(RecvError::Timeout) => Err(self.timed_out(method, timeout)),
            Err(RecvError::Closed) => Err(self.died(method)),
        }
    }

    fn write_line(&mut self, message: &Value) -> Result<()> {
        let name = self.name.clone();
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| anyhow!("server '{name}' is no longer running"))?;
        let mut line = serde_json::to_string(message)?;
        line.push('\n');
        stdin
            .write_all(line.as_bytes())
            .with_context(|| format!("failed to write to server '{name}'"))?;
        stdin
            .flush()
            .with_context(|| format!("failed to flush server '{name}'"))?;
        Ok(())
    }

    fn timed_out(&self, method: &str, timeout: Option<Duration>) -> anyhow::Error {
        let dropped = self.dropped.swap(0, Ordering::Relaxed);
        let dropped_note = if dropped == 0 {
            String::new()
        } else {
            format!(
                "; {dropped} message(s) were dropped because the backend produced too much output"
            )
        };
        match timeout {
            Some(timeout) => anyhow!(
                "server '{}' did not answer '{method}' within {}s{}",
                self.name,
                timeout.as_secs(),
                dropped_note
            ),
            None => anyhow!(
                "server '{}' stopped answering '{method}'{dropped_note}",
                self.name
            ),
        }
    }

    fn died(&mut self, method: &str) -> anyhow::Error {
        let status = match self.child.try_wait() {
            Ok(Some(status)) => format!(" (exit status: {status})"),
            _ => String::new(),
        };
        let dropped = self.dropped.swap(0, Ordering::Relaxed);
        let dropped_note = if dropped == 0 {
            String::new()
        } else {
            format!(", {dropped} unsolicited messages were dropped")
        };
        anyhow!(
            "server '{}' exited before answering '{method}'{status}{dropped_note}",
            self.name
        )
    }

    /// Send a JSON-RPC notification; no response is expected.
    pub fn notify(&mut self, method: &str, params: Value) -> Result<()> {
        self.write_line(&json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params
        }))
    }

    /// Forward a `tools/call` to this server.
    ///
    /// The caller has already rewritten `name` to the tool name this backend knows,
    /// so `_meta` and any future parameter fields survive the hop unchanged.
    pub fn call_tool(&mut self, params: Value) -> Result<Value> {
        self.request("tools/call", params, self.timeout)
    }

    pub fn tool_count(&self) -> usize {
        self.tools.len()
    }

    pub fn instructions(&self) -> Option<&str> {
        self.instructions.as_deref()
    }

    pub fn server_info(&self) -> Option<&Value> {
        self.server_info.as_ref()
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Has this backend exited? Reaps it if so; `None` while it is still running.
    pub fn exited_status(&mut self) -> Option<std::process::ExitStatus> {
        match self.child.try_wait() {
            Ok(Some(status)) => Some(status),
            _ => None,
        }
    }

    /// Ask the server to exit, and make sure it really is gone.
    ///
    /// Closing stdin is the only graceful shutdown a stdio MCP server has; anything
    /// still alive after `grace` is terminated along with its process group.
    pub fn shutdown(&mut self, grace: Duration) -> Result<()> {
        drop(self.stdin.take());
        if platform::wait_for_exit(&mut self.child, grace) {
            return Ok(());
        }
        platform::terminate(&mut self.child)
    }

    fn handshake(&mut self, timeout: Duration) -> Result<Vec<Value>> {
        let result = self.request(
            "initialize",
            json!({
                "protocolVersion": HANDSHAKE_PROTOCOL_VERSIONS[0],
                "capabilities": {},
                "clientInfo": { "name": "mcp-ctl", "version": env!("CARGO_PKG_VERSION") }
            }),
            Some(timeout),
        )?;

        let (instructions, server_info) = handshake_metadata(&result);
        self.instructions = instructions;
        self.server_info = server_info;

        let version = result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or("<missing>");
        if !protocol_version_supported(version) {
            errln!(
                "warning: server '{}' negotiated MCP revision '{version}', which mcp-ctl does not know; its tool calls are forwarded as-is",
                self.name
            );
        }

        self.notify("notifications/initialized", json!({}))?;

        let tools = self.request("tools/list", json!({}), Some(timeout))?;
        Ok(tools
            .get("tools")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }
}

impl Drop for ChildServer {
    /// Wake the reader thread so a dropped backend stops buffering its output.
    fn drop(&mut self) {
        self.rx.close();
    }
}

/// Point-in-time view of one backend server, used for status reporting (tray icon).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerStatus {
    pub name: String,
    pub tool_count: usize,
    /// False when the child process has exited.
    pub running: bool,
    /// True when it was stopped on purpose rather than crashing, so a report can tell
    /// "waiting for you to start it" from "something went wrong".
    pub stopped: bool,
}

/// How the hub advertises itself and what it exposes to clients.
#[derive(Clone, Copy, Debug)]
pub struct HubOptions {
    /// Publish the built-in read-only `mcp_ctl_servers` catalog tool.
    pub catalog_tool: bool,
    /// True when the hub is reachable only locally and unauthenticated, so idle and
    /// stopped servers may be advertised alongside running ones.
    pub local_only: bool,
}

impl Default for HubOptions {
    fn default() -> Self {
        Self {
            catalog_tool: true,
            local_only: true,
        }
    }
}

/// The hub: every served backend, and the tool names they are published under.
pub struct Hub {
    /// One lock over the whole relationship, so a backend, the names it publishes and the
    /// definitions clients see can never disagree. Each backend still has a lock of its
    /// own, so a slow tool call cannot stall the other servers.
    registry: RwLock<Registry>,
    options: HubOptions,
    calls: AtomicU64,
}

/// Safe metadata about one enabled profile server, safe to advertise to clients.
#[derive(Clone, Debug, Default)]
struct ConfiguredServer {
    description: Option<String>,
    prefix: Option<String>,
}

/// What the hub knows: which backends exist, which tool names they publish, and the
/// definitions `tools/list` hands out.
struct Registry {
    /// One entry per backend, keyed by its name in the profile file.
    backends: BTreeMap<String, Backend>,
    /// Exposed tool name -> the backend and tool name behind it.
    routes: BTreeMap<String, ToolRoute>,
    /// Tool definitions exactly as `tools/list` returns them.
    tools: Vec<Value>,
    /// Enabled profile servers, with only the metadata that is safe to advertise.
    configured: BTreeMap<String, ConfiguredServer>,
    /// Reserve `mcp_ctl_servers` so a backend tool cannot shadow the catalog tool.
    catalog_tool: bool,
    /// Whether `sync_catalog` has supplied the profile's server set, so non-running
    /// backends absent from it can be hidden from the advertised catalogue.
    catalog_synced: bool,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            backends: BTreeMap::new(),
            routes: BTreeMap::new(),
            tools: Vec::new(),
            configured: BTreeMap::new(),
            catalog_tool: true,
            catalog_synced: false,
        }
    }
}

impl Registry {
    /// Publish a backend's tools, renaming anything that collides.
    ///
    /// Returns how many were published and the renames, for the caller to report.
    fn publish(
        &mut self,
        name: &str,
        prefix: Option<&str>,
        filter: Option<&ToolFilter>,
        definitions: &[Value],
    ) -> (usize, Vec<String>) {
        let mut renamed = Vec::new();
        let mut published = 0;
        for tool in definitions {
            let Some(original) = tool.get("name").and_then(Value::as_str) else {
                continue;
            };
            if let Some(filter) = filter
                && !filter.allows(original)
            {
                continue;
            }
            let reserve_catalog = self.catalog_tool;
            let exposed = exposed_tool_name(name, prefix, original, |candidate| {
                (reserve_catalog && candidate == CATALOG_TOOL_NAME)
                    || self.routes.contains_key(candidate)
            });
            if exposed != original {
                renamed.push(format!("{original} -> {exposed}"));
            }
            let mut definition = tool.clone();
            if let Some(object) = definition.as_object_mut() {
                object.insert("name".to_string(), json!(exposed));
                let tag = format!("[{name}]");
                let description = match tool.get("description").and_then(Value::as_str) {
                    Some(existing) => {
                        let trimmed = existing.trim_start();
                        if trimmed.is_empty() {
                            tag
                        } else if let Some(rest) = trimmed.strip_prefix(&tag) {
                            let rest = rest.trim_start();
                            if rest.is_empty() {
                                tag
                            } else {
                                format!("{tag} {rest}")
                            }
                        } else {
                            format!("{tag} {trimmed}")
                        }
                    }
                    None => tag,
                };
                object.insert("description".to_string(), json!(description));
            }
            self.routes.insert(
                exposed,
                ToolRoute {
                    server: name.to_string(),
                    tool: original.to_string(),
                },
            );
            self.tools.push(definition);
            published += 1;
        }
        (published, renamed)
    }

    /// Take back everything a set of backends published.
    ///
    /// Routes and definitions go together: a definition whose route is gone would be
    /// listed but unanswerable, and a route without a definition would be invisible.
    fn withdraw(&mut self, names: &BTreeSet<String>) {
        self.routes
            .retain(|_, route| !names.contains(route.server.as_str()));
        let published: BTreeSet<String> = self.routes.keys().cloned().collect();
        self.tools.retain(|tool| {
            tool.get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| published.contains(name))
        });
    }
}

/// A served backend: the process, plus how many tools it contributed and whether it is
/// still running, so that `status` never waits for a backend that is busy in a call.
struct Backend {
    server: Arc<Mutex<Served>>,
    tools: usize,
    alive: bool,
    /// Stopped on request, as opposed to having exited on its own.
    stopped: bool,
    /// The backend's process id, so it can be stopped even if the lock is busy. Zero
    /// for a remote server, which has no process to signal.
    pid: u32,
    prefix: Option<String>,
    description: Option<String>,
    instructions: Option<String>,
    server_info: Option<Value>,
}

/// What a backend is: a local process, or a remote endpoint reached over HTTP.
///
/// The hub publishes tools and forwards calls the same way for both, so the
/// difference lives here and nowhere else.
pub enum Served {
    Stdio(ChildServer),
    /// Boxed: a `ChildServer` is much larger than a `RemoteServer`, and every
    /// backend slot would otherwise be sized for the larger one.
    Remote(Box<RemoteServer>),
}

impl Served {
    fn call_tool(&mut self, params: Value) -> Result<Value> {
        match self {
            Self::Stdio(server) => server.call_tool(params),
            Self::Remote(server) => server.call_tool(params),
        }
    }

    fn shutdown(&mut self, grace: Duration) -> Result<()> {
        match self {
            Self::Stdio(server) => server.shutdown(grace),
            Self::Remote(server) => server.shutdown(grace),
        }
    }

    /// Why this backend is gone, or `None` while it is still usable.
    fn exited_status(&mut self) -> Option<String> {
        match self {
            Self::Stdio(server) => server.exited_status().map(|status| status.to_string()),
            // A remote server has no process: it is reachable per request or the
            // request fails. There is nothing to supervise in the background.
            Self::Remote(_) => None,
        }
    }
}

#[derive(Clone, Debug)]
struct ToolRoute {
    server: String,
    tool: String,
}

/// Longest summary shown in hub instructions and the roster text before truncation.
const SUMMARY_MAX_CHARS: usize = 160;

/// Collapse all whitespace in a summary to single spaces, then truncate on a char boundary.
fn summarize(text: &str) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= SUMMARY_MAX_CHARS {
        return collapsed;
    }
    let mut truncated: String = collapsed.chars().take(SUMMARY_MAX_CHARS - 3).collect();
    truncated.push_str("...");
    truncated
}

/// Whether a summary would be truncated, measured before truncation.
fn exceeds_summary_limit(text: &str) -> bool {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .count()
        > SUMMARY_MAX_CHARS
}

/// Collapse any embedded whitespace so a value cannot break a single line.
fn single_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_markdown_rule(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.len() >= 3 && (trimmed.chars().all(|c| c == '-') || trimmed.chars().all(|c| c == '='))
}

/// First meaningful line of backend instructions: skip headings and rules, falling back
/// to the first heading's text when nothing else is left.
fn first_meaningful_instruction_line(instructions: &str) -> Option<String> {
    let lines: Vec<&str> = instructions
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if let Some(line) = lines
        .iter()
        .find(|line| !line.starts_with('#') && !is_markdown_rule(line))
    {
        return Some((*line).to_string());
    }
    if let Some(line) = lines.iter().find(|line| line.starts_with('#')) {
        return Some(line.trim_start_matches('#').trim().to_string())
            .filter(|line| !line.is_empty());
    }
    None
}

fn prefix_suffix(prefix: Option<&str>) -> String {
    match prefix {
        Some(prefix) if !prefix.is_empty() => format!(", prefix: {prefix}_"),
        _ => String::new(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ServerState {
    Running,
    Idle,
    Stopped,
    Exited,
}

impl ServerState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Idle => "idle",
            Self::Stopped => "stopped",
            Self::Exited => "exited",
        }
    }
}

/// A point-in-time, privacy-filtered view of one server for instructions and the catalog.
struct ServerView {
    name: String,
    state: ServerState,
    tool_count: usize,
    prefix: Option<String>,
    description: Option<String>,
    instructions: Option<String>,
    server_info: Option<Value>,
    tools: Vec<String>,
}

fn resolve_summary(view: &ServerView) -> Option<String> {
    if let Some(description) = view.description.as_deref()
        && !description.trim().is_empty()
    {
        return Some(summarize(description));
    }
    if let Some(instructions) = &view.instructions
        && let Some(line) = first_meaningful_instruction_line(instructions)
    {
        return Some(summarize(&line));
    }
    if let Some(info) = &view.server_info {
        if let Some(title) = info
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|title| !title.is_empty())
            && !title.eq_ignore_ascii_case(&view.name)
        {
            return Some(summarize(title));
        }
        if let Some(info_name) = info
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            && !info_name.eq_ignore_ascii_case(&view.name)
        {
            return Some(summarize(info_name));
        }
    }
    if view.state == ServerState::Running && !view.tools.is_empty() {
        let sample = view
            .tools
            .iter()
            .take(5)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let summary = if view.tools.len() > 5 {
            format!("Tools: {sample} (+{} more)", view.tools.len() - 5)
        } else {
            format!("Tools: {sample}")
        };
        return Some(summarize(&summary));
    }
    None
}

fn needs_full_instructions_note(view: &ServerView, catalog_tool: bool) -> bool {
    if !catalog_tool {
        return false;
    }
    let Some(instructions) = &view.instructions else {
        return false;
    };
    if view
        .description
        .as_deref()
        .is_some_and(|description| !description.trim().is_empty())
    {
        return true;
    }
    let non_empty_lines = instructions
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count();
    if non_empty_lines > 1 {
        return true;
    }
    first_meaningful_instruction_line(instructions).is_some_and(|line| exceeds_summary_limit(&line))
}

impl Default for Hub {
    fn default() -> Self {
        Self::new()
    }
}

/// Everything needed to start one backend.
pub struct BackendSpec<'a> {
    pub name: &'a str,
    pub command: &'a str,
    pub args: &'a [String],
    pub cwd: Option<&'a Path>,
    pub env: &'a [(String, String)],
    pub env_clear: bool,
    pub prefix: Option<&'a str>,
    pub description: Option<&'a str>,
    pub filter: Option<&'a ToolFilter>,
    pub timeouts: BackendTimeouts,
}

/// Everything needed to connect one remote backend.
pub struct RemoteSpec<'a> {
    pub name: &'a str,
    pub url: &'a str,
    pub headers: Vec<(String, String)>,
    /// `None` when the profile supplies its own credential (or opts out of auth).
    pub oauth: Option<oauth::Client>,
    pub prefix: Option<&'a str>,
    pub description: Option<&'a str>,
    pub filter: Option<&'a ToolFilter>,
    pub timeouts: BackendTimeouts,
}

impl Hub {
    pub fn new() -> Self {
        Self::with_options(HubOptions::default())
    }

    pub fn with_options(options: HubOptions) -> Self {
        Self {
            registry: RwLock::new(Registry {
                catalog_tool: options.catalog_tool,
                ..Registry::default()
            }),
            options,
            calls: AtomicU64::new(0),
        }
    }

    /// Start a backend server and publish the tools that survive its filter.
    pub fn add_server(&self, spec: BackendSpec<'_>) -> Result<usize> {
        let mut server = ChildServer::spawn(
            spec.name,
            spec.command,
            spec.args,
            spec.cwd,
            spec.env,
            spec.env_clear,
            spec.timeouts,
        )?;
        let available = server.tool_count();
        let pid = server.pid();
        let instructions = server.instructions().map(str::to_string);
        let server_info = server.server_info().cloned();

        // Publishing and registering happen under one lock, so the routes, the definitions
        // and the backend itself can never disagree.
        let (published, renamed) = {
            let mut registry = write_lock(&self.registry);
            // Two `server start` requests for the same name can race here. The loser
            // must not leave a second process running that nobody can reach.
            if registry
                .backends
                .get(spec.name)
                .is_some_and(|backend| backend.alive)
            {
                drop(registry);
                let _ = server.shutdown(platform::GRACEFUL_EXIT);
                bail!("'{}' is already running", spec.name);
            }
            let (published, renamed) =
                registry.publish(spec.name, spec.prefix, spec.filter, &server.tools);
            let configured = registry.configured.get(spec.name);
            let description = spec
                .description
                .map(str::to_string)
                .or_else(|| configured.and_then(|entry| entry.description.clone()));
            // Mirror the prefix `publish` actually used, not a newer configured one.
            let prefix = spec.prefix.map(str::to_string);
            registry.backends.insert(
                spec.name.to_string(),
                Backend {
                    server: Arc::new(Mutex::new(Served::Stdio(server))),
                    tools: published,
                    alive: true,
                    stopped: false,
                    pid,
                    prefix,
                    description,
                    instructions,
                    server_info,
                },
            );
            (published, renamed)
        };

        self.report(spec.name, spec.prefix, available, published, &renamed);
        Ok(published)
    }

    /// Connect a remote server and publish the tools that survive its filter.
    pub fn add_remote(&self, spec: RemoteSpec<'_>) -> Result<usize> {
        let mut server =
            RemoteServer::connect(spec.name, spec.url, spec.headers, spec.oauth, spec.timeouts)?;
        let available = server.tools().len();
        let definitions = server.tools().to_vec();
        let instructions = server.instructions().map(str::to_string);
        let server_info = server.server_info().cloned();

        let (published, renamed) = {
            let mut registry = write_lock(&self.registry);
            if registry
                .backends
                .get(spec.name)
                .is_some_and(|backend| backend.alive)
            {
                drop(registry);
                let _ = server.shutdown(platform::GRACEFUL_EXIT);
                bail!("'{}' is already running", spec.name);
            }
            let (published, renamed) =
                registry.publish(spec.name, spec.prefix, spec.filter, &definitions);
            let configured = registry.configured.get(spec.name);
            let description = spec
                .description
                .map(str::to_string)
                .or_else(|| configured.and_then(|entry| entry.description.clone()));
            // Mirror the prefix `publish` actually used, not a newer configured one.
            let prefix = spec.prefix.map(str::to_string);
            registry.backends.insert(
                spec.name.to_string(),
                Backend {
                    server: Arc::new(Mutex::new(Served::Remote(Box::new(server)))),
                    tools: published,
                    alive: true,
                    stopped: false,
                    // No process to signal; shutdown goes through the session instead.
                    pid: 0,
                    prefix,
                    description,
                    instructions,
                    server_info,
                },
            );
            (published, renamed)
        };

        self.report(spec.name, spec.prefix, available, published, &renamed);
        Ok(published)
    }

    /// Refresh the safe catalogue metadata advertised to clients from the profile.
    ///
    /// Only enabled servers and only description/prefix are kept: commands, arguments,
    /// URLs, paths and environment variable names never enter the advertised catalogue.
    pub fn sync_catalog(&self, servers: &BTreeMap<String, McpServer>) {
        let configured: BTreeMap<String, ConfiguredServer> = servers
            .iter()
            .filter(|(_, server)| server.enabled)
            .map(|(name, server)| {
                (
                    name.clone(),
                    ConfiguredServer {
                        description: server.description.clone(),
                        prefix: server.prefix.clone(),
                    },
                )
            })
            .collect();
        let mut registry = write_lock(&self.registry);
        registry.configured = configured;
        registry.catalog_synced = true;
        let Registry {
            backends,
            configured: catalog,
            ..
        } = &mut *registry;
        for (name, backend) in backends.iter_mut() {
            if let Some(entry) = catalog.get(name) {
                backend.description = entry.description.clone();
                // A running backend's published routes still carry its startup prefix;
                // update the advertised prefix only once it is no longer running.
                if !backend.alive {
                    backend.prefix = entry.prefix.clone();
                }
            }
        }
    }

    /// The servers visible to a client under the hub's privacy setting, sorted by name.
    fn visible_servers(&self) -> Vec<ServerView> {
        let registry = read_lock(&self.registry);
        let local_only = self.options.local_only;
        let names: BTreeSet<String> = registry
            .backends
            .keys()
            .cloned()
            .chain(registry.configured.keys().cloned())
            .collect();
        let mut views = Vec::new();
        for name in names {
            let backend = registry.backends.get(&name);
            let configured = registry.configured.get(&name);
            let state = match backend {
                Some(backend) if backend.alive => ServerState::Running,
                Some(backend) if backend.stopped => ServerState::Stopped,
                Some(_) => ServerState::Exited,
                None => ServerState::Idle,
            };
            if !local_only && state != ServerState::Running {
                continue;
            }
            if registry.catalog_synced
                && state != ServerState::Running
                && !registry.configured.contains_key(&name)
            {
                continue;
            }
            let tools = if state == ServerState::Running {
                registry
                    .routes
                    .iter()
                    .filter(|(_, route)| route.server == name)
                    .map(|(exposed, _)| exposed.clone())
                    .collect()
            } else {
                Vec::new()
            };
            let tool_count = if state == ServerState::Running {
                backend.map_or(0, |backend| backend.tools)
            } else {
                0
            };
            views.push(ServerView {
                name: name.clone(),
                state,
                tool_count,
                prefix: match backend {
                    Some(backend) => backend.prefix.clone(),
                    None => configured.and_then(|entry| entry.prefix.clone()),
                },
                description: backend
                    .and_then(|backend| backend.description.clone())
                    .or_else(|| configured.and_then(|entry| entry.description.clone())),
                instructions: backend.and_then(|backend| backend.instructions.clone()),
                server_info: backend.and_then(|backend| backend.server_info.clone()),
                tools,
            });
        }
        views
    }

    /// Hub `instructions` summarizing visible servers for both `initialize` and
    /// `server/discover`. `None` only when the hub has no visible servers at all.
    fn synthesized_instructions(&self) -> Option<String> {
        let visible = self.visible_servers();
        if visible.is_empty() {
            return None;
        }
        let running: Vec<&ServerView> = visible
            .iter()
            .filter(|view| view.state == ServerState::Running)
            .collect();
        let mut line = if running.is_empty() {
            "MCP hub serving 0 active servers".to_string()
        } else {
            let items = running
                .iter()
                .map(|view| {
                    let prefix = view.prefix.as_deref().map(single_line);
                    format!(
                        "{} ({} tool(s){})",
                        single_line(&view.name),
                        view.tool_count,
                        prefix_suffix(prefix.as_deref())
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            format!("MCP hub serving {} server(s): {items}", running.len())
        };
        if self.options.local_only {
            for (state, label) in [
                (ServerState::Idle, "idle"),
                (ServerState::Stopped, "stopped"),
                (ServerState::Exited, "exited"),
            ] {
                let names: Vec<String> = visible
                    .iter()
                    .filter(|view| view.state == state)
                    .map(|view| single_line(&view.name))
                    .collect();
                if !names.is_empty() {
                    line.push_str(&format!("; {label}: {}", names.join(", ")));
                }
            }
        }
        if self.options.catalog_tool {
            line.push_str(
                ". Tool descriptions start with [server]; call mcp_ctl_servers for server details and usage instructions.",
            );
        } else {
            line.push_str(". Tool descriptions start with [server].");
        }

        let mut lines = vec![line];
        for view in visible
            .iter()
            .filter(|view| view.state == ServerState::Running)
        {
            let mut bullet = format!(
                "- {} (running, {} tool(s){})",
                view.name,
                view.tool_count,
                prefix_suffix(view.prefix.as_deref())
            );
            if let Some(summary) = resolve_summary(view) {
                bullet.push_str(": ");
                bullet.push_str(&summary);
            }
            if needs_full_instructions_note(view, self.options.catalog_tool) {
                bullet.push_str(" (full instructions via mcp_ctl_servers)");
            }
            lines.push(bullet);
        }
        if self.options.local_only {
            for view in visible
                .iter()
                .filter(|view| view.state != ServerState::Running)
            {
                let mut bullet = format!(
                    "- {} ({}{})",
                    view.name,
                    view.state.as_str(),
                    prefix_suffix(view.prefix.as_deref())
                );
                if let Some(summary) = resolve_summary(view) {
                    bullet.push_str(": ");
                    bullet.push_str(&summary);
                }
                bullet.push_str(&format!(
                    " — start locally with: mcp-ctl server start {}",
                    view.name
                ));
                lines.push(bullet);
            }
        }
        Some(lines.join("\n"))
    }

    fn catalog_call(&self, id: Value, params: &Value) -> Value {
        let arguments = match params.get("arguments") {
            None | Some(Value::Null) => json!({}),
            Some(value @ Value::Object(_)) => value.clone(),
            Some(_) => {
                return rpc_error(
                    id,
                    errors::INVALID_PARAMS,
                    "arguments must be an object".to_string(),
                );
            }
        };
        let Some(object) = arguments.as_object() else {
            unreachable!("the match above accepts only JSON objects")
        };
        for key in object.keys() {
            if key != "server" {
                return rpc_error(
                    id,
                    errors::INVALID_PARAMS,
                    format!("unknown argument '{key}'"),
                );
            }
        }
        let target = match object.get("server") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) => {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            Some(_) => {
                return rpc_error(
                    id,
                    errors::INVALID_PARAMS,
                    "argument 'server' must be a string or null".to_string(),
                );
            }
        };

        let visible = self.visible_servers();
        let Some(target) = target else {
            let (text, structured) = self.catalog_roster(&visible);
            return rpc_result(
                id,
                json!({
                    "content": [{ "type": "text", "text": text }],
                    "structuredContent": structured
                }),
            );
        };
        let Some(view) = visible.iter().find(|view| view.name == target) else {
            let available = if visible.is_empty() {
                "none".to_string()
            } else {
                visible
                    .iter()
                    .map(|view| view.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            return rpc_result(
                id,
                json!({
                    "isError": true,
                    "content": [{
                        "type": "text",
                        "text": format!("Unknown server '{target}'. Available servers: {available}")
                    }]
                }),
            );
        };
        let (text, structured) = self.catalog_drilldown(view);
        rpc_result(
            id,
            json!({
                "content": [{ "type": "text", "text": text }],
                "structuredContent": structured
            }),
        )
    }

    fn catalog_roster(&self, visible: &[ServerView]) -> (String, Value) {
        let servers: Vec<Value> = visible
            .iter()
            .map(|view| {
                json!({
                    "name": view.name.clone(),
                    "status": view.state.as_str(),
                    "tool_count": view.tool_count,
                    "prefix": view.prefix.clone(),
                    "summary": resolve_summary(view),
                    "has_instructions": view.instructions.is_some()
                })
            })
            .collect();
        let start_hint = (self.options.local_only
            && visible
                .iter()
                .any(|view| view.state != ServerState::Running))
        .then_some("Start an idle or stopped server locally with: mcp-ctl server start <name>");
        let mut structured = json!({ "servers": servers });
        if let Some(hint) = start_hint {
            structured["start_hint"] = json!(hint);
        }

        let mut lines = Vec::new();
        if visible.is_empty() {
            lines.push("No servers are currently served by this hub.".to_string());
        } else {
            for view in visible {
                let count = if view.state == ServerState::Running {
                    format!(", {} tool(s)", view.tool_count)
                } else {
                    String::new()
                };
                let summary = resolve_summary(view)
                    .map(|summary| format!(": {summary}"))
                    .unwrap_or_default();
                let instructions_hint = view
                    .instructions
                    .as_ref()
                    .map(|_| format!(" (full instructions: pass server=\"{}\")", view.name))
                    .unwrap_or_default();
                lines.push(format!(
                    "- {} ({}{count}{}){summary}{instructions_hint}",
                    view.name,
                    view.state.as_str(),
                    prefix_suffix(view.prefix.as_deref())
                ));
            }
        }
        if let Some(hint) = start_hint {
            lines.push(hint.to_string());
        }
        (lines.join("\n"), structured)
    }

    fn catalog_drilldown(&self, view: &ServerView) -> (String, Value) {
        let description = view
            .description
            .as_deref()
            .filter(|description| !description.trim().is_empty())
            .map(str::to_string);
        let start_command = (self.options.local_only && view.state != ServerState::Running)
            .then(|| format!("mcp-ctl server start {}", view.name));
        let mut structured = json!({
            "name": view.name.clone(),
            "status": view.state.as_str(),
            "tool_count": view.tool_count,
            "prefix": view.prefix.clone(),
            "description": description.clone(),
            "instructions": view.instructions.clone(),
            "serverInfo": view.server_info.clone(),
            "tools": view.tools.clone()
        });
        if let Some(command) = &start_command {
            structured["start_command"] = json!(command);
        }

        let mut lines = vec![format!(
            "{} ({}, {} tool(s))",
            view.name,
            view.state.as_str(),
            view.tool_count
        )];
        if let Some(prefix) = view.prefix.as_deref().filter(|prefix| !prefix.is_empty()) {
            lines.push(format!("prefix: {prefix}_"));
        }
        if let Some(description) = &description {
            lines.push(format!("description: {description}"));
        }
        if let Some(server_info) = &view.server_info {
            lines.push(format!("serverInfo: {server_info}"));
        }
        if let Some(instructions) = &view.instructions {
            lines.push("instructions:".to_string());
            lines.push(instructions.clone());
        }
        if view.state == ServerState::Running && !view.tools.is_empty() {
            lines.push(format!("tools: {}", view.tools.join(", ")));
        } else {
            lines.push("tools: none".to_string());
        }
        if let Some(command) = &start_command {
            lines.push(format!("start_command: {command}"));
        }
        (lines.join("\n"), structured)
    }

    fn report(
        &self,
        name: &str,
        prefix: Option<&str>,
        available: usize,
        published: usize,
        renamed: &[String],
    ) {
        let prefix_note = match prefix {
            Some(prefix) => format!(" [prefix: {prefix}_]"),
            None => String::new(),
        };
        outln!(
            "  ✓ '{}' connected ({published} tool{}){prefix_note}",
            name,
            if published == 1 { "" } else { "s" }
        );
        let hidden = available.saturating_sub(published);
        if hidden > 0 {
            outln!("    {hidden} tool(s) hidden by the tool filter");
        }
        if !renamed.is_empty() {
            // Users deserve to know why `search` came back as `github_search`.
            outln!("    exposed as: {}", renamed.join(", "));
        }
    }

    /// Dispatch one JSON-RPC message.
    ///
    /// Returns `None` for notifications, which must never get a response.
    pub fn handle(&self, message: &Value) -> Option<Value> {
        let method = message
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();

        // Notifications never get an answer, whatever they are called.
        if method.starts_with("notifications/") {
            return None;
        }

        let id = match message.get("id") {
            Some(id) => id.clone(),
            None => {
                // A request without an id is indistinguishable from a notification,
                // so answering it with an error keeps the client from hanging.
                return Some(rpc_error(
                    Value::Null,
                    errors::INVALID_REQUEST,
                    format!("'{method}' is a request and needs an \"id\""),
                ));
            }
        };
        let params = message.get("params").cloned().unwrap_or_else(|| json!({}));

        match method {
            "initialize" => Some(self.initialize(id, &params)),
            "server/discover" => Some(self.discover(id)),
            "ping" => Some(rpc_result(id, json!({}))),
            "tools/list" => {
                let mut tools = Vec::new();
                if self.options.catalog_tool {
                    tools.push(catalog_tool_definition());
                }
                tools.extend(read_lock(&self.registry).tools.iter().cloned());
                Some(rpc_result(id, json!({ "tools": tools })))
            }
            "tools/call" => Some(self.tools_call(id, &params)),
            other => Some(rpc_error(
                id,
                errors::METHOD_NOT_FOUND,
                format!("method '{other}' is not implemented by mcp-ctl"),
            )),
        }
    }

    /// Answer `initialize`, negotiating the revision the client asked for.
    fn initialize(&self, id: Value, params: &Value) -> Value {
        let requested = params.get("protocolVersion").and_then(Value::as_str);
        let mut result = json!({
            "protocolVersion": negotiate_protocol_version(requested),
            "capabilities": capabilities(),
            "serverInfo": server_info()
        });
        if let Some(instructions) = self.synthesized_instructions() {
            result["instructions"] = json!(instructions);
        }
        rpc_result(id, result)
    }

    fn discover(&self, id: Value) -> Value {
        let versions: Vec<&str> = HANDSHAKE_PROTOCOL_VERSIONS
            .iter()
            .chain(MODERN_PROTOCOL_VERSIONS)
            .copied()
            .collect();
        let mut result = json!({
            "supportedVersions": versions,
            "capabilities": capabilities(),
            "_meta": { "io.modelcontextprotocol/serverInfo": server_info() }
        });
        if let Some(instructions) = self.synthesized_instructions() {
            result["instructions"] = json!(instructions);
        }
        rpc_result(id, result)
    }

    fn tools_call(&self, id: Value, params: &Value) -> Value {
        let tool = params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();

        if self.options.catalog_tool && tool == CATALOG_TOOL_NAME {
            return self.catalog_call(id, params);
        }

        // Resolve the route and clone the backend handle under one read, then release the
        // registry before touching a backend: locks are never held nested, which is what
        // makes the ordering deadlock-free.
        let (route, server) = {
            let registry = read_lock(&self.registry);
            let route = registry.routes.get(tool).cloned();
            let server = route
                .as_ref()
                .and_then(|route| registry.backends.get(&route.server))
                .map(|backend| Arc::clone(&backend.server));
            (route, server)
        };
        let Some(route) = route else {
            return rpc_error(
                id,
                errors::METHOD_NOT_FOUND,
                format!("unknown tool '{tool}'"),
            );
        };
        let Some(server) = server else {
            return rpc_error(
                id,
                errors::INTERNAL_ERROR,
                format!("server '{}' is not running", route.server),
            );
        };

        let mut forwarded = params.clone();
        if let Some(object) = forwarded.as_object_mut() {
            object.insert("name".to_string(), json!(route.tool));
        }

        self.calls.fetch_add(1, Ordering::Relaxed);
        let started = Instant::now();
        let result = mutex_lock(&server).call_tool(forwarded);
        let elapsed = started.elapsed();

        // Audit line: answers "did the agent call the deploy tool, and when?" without
        // needing -v. The timestamp is seconds since the Unix epoch.
        let stamp = crate::control::now_secs();
        match &result {
            Ok(_) => outln!(
                "[tool] t={stamp} {}/{} ok in {elapsed:?}",
                route.server,
                route.tool
            ),
            Err(error) => outln!(
                "[tool] t={stamp} {}/{} failed in {elapsed:?}: {error}",
                route.server,
                route.tool
            ),
        }

        match result {
            Ok(result) => rpc_result(id, result),
            // Forward a backend's own error verbatim: clients act on the code.
            Err(error) => match error.downcast_ref::<JsonRpcError>() {
                Some(backend) => rpc_error_with_data(
                    id,
                    backend.code,
                    backend.message.clone(),
                    backend.data.clone(),
                ),
                None => rpc_error(id, errors::SERVER_ERROR, error.to_string()),
            },
        }
    }

    /// Stop every backend, giving each one a moment to exit on its own.
    pub fn shutdown(&self) {
        let running: Vec<(String, Backend)> = {
            let mut registry = write_lock(&self.registry);
            let backends = std::mem::take(&mut registry.backends);
            registry.routes.clear();
            registry.tools.clear();
            backends.into_iter().collect()
        };
        for (name, backend) in running {
            outln!("Stopping '{name}'...");
            // Graceful path first. If a tool call still holds the lock, stop the whole
            // process group instead: shutdown must not wait for a runaway tool.
            match backend.server.try_lock() {
                Ok(mut server) => {
                    if let Err(error) = server.shutdown(platform::GRACEFUL_EXIT) {
                        errln!("warning: failed to stop '{name}': {error}");
                    }
                }
                Err(_) => {
                    errln!("warning: '{name}' is still busy; terminating its process group");
                    if backend.pid == 0 {
                        // A remote backend has no group to terminate; dropping the
                        // connection is all there is.
                        continue;
                    }
                    if let Err(error) = platform::terminate_group(backend.pid) {
                        errln!("warning: failed to stop '{name}': {error}");
                    }
                }
            }
        }
    }

    /// Withdraw the tools of backends whose process has exited.
    ///
    /// Returns one line per newly dead backend so the caller can report it. Cheap:
    /// one non-blocking `waitpid` per backend, no backend locks held across the work.
    pub fn drop_dead(&self) -> Vec<(String, String)> {
        let mut gone = Vec::new();
        {
            let mut registry = write_lock(&self.registry);
            let Registry {
                backends,
                configured,
                catalog_synced,
                ..
            } = &mut *registry;
            for (name, backend) in backends.iter_mut() {
                if !backend.alive {
                    continue;
                }
                // `try_lock`: a backend that is busy answering a call is not dead, and
                // the supervisor must never wait on one.
                let exited = backend
                    .server
                    .try_lock()
                    .ok()
                    .and_then(|mut server| server.exited_status());
                if let Some(status) = exited {
                    backend.alive = false;
                    if *catalog_synced {
                        let entry = configured.get(name);
                        backend.prefix = entry.and_then(|entry| entry.prefix.clone());
                        backend.description = entry.and_then(|entry| entry.description.clone());
                    }
                    gone.push((name.clone(), status));
                }
            }
            if gone.is_empty() {
                return gone;
            }

            // Withdraw what the dead backends published: their routes, and the definitions
            // that went with them.
            let dead: BTreeSet<String> = backends
                .iter()
                .filter(|(_, backend)| !backend.alive)
                .map(|(name, _)| name.clone())
                .collect();
            registry.withdraw(&dead);
        }
        gone
    }

    /// Stop one backend and withdraw its tools, leaving every other server serving.
    ///
    /// Returns `true` when it was running. Stopping something already stopped is not an
    /// error: `restart` is defined as stop-then-start, and a crashed backend is already
    /// gone. The entry stays in the registry as `running: false` so `status` can still
    /// name it.
    pub fn stop_backend(&self, name: &str) -> Result<bool> {
        let (server, pid) = {
            let mut registry = write_lock(&self.registry);
            let Registry {
                backends,
                configured,
                catalog_synced,
                ..
            } = &mut *registry;
            let Some(backend) = backends.get_mut(name) else {
                bail!("'{name}' is not served by this hub");
            };
            if !backend.alive {
                return Ok(false);
            }
            let server = Arc::clone(&backend.server);
            let pid = backend.pid;
            backend.alive = false;
            backend.stopped = true;
            if *catalog_synced {
                let entry = configured.get(name);
                backend.prefix = entry.and_then(|entry| entry.prefix.clone());
                backend.description = entry.and_then(|entry| entry.description.clone());
            }
            // Nothing may point at the backend before it is stopped, or a call could
            // arrive for a process that is on its way out.
            registry.withdraw(&BTreeSet::from([name.to_string()]));
            (server, pid)
        };

        // Outside the registry lock: a graceful stop can take seconds, and that lock is
        // the whole hub. A tool call already in flight holds the backend's own lock, so
        // fall back to the process group exactly like a full shutdown does.
        match server.try_lock() {
            Ok(mut served) => {
                if let Err(error) = served.shutdown(platform::GRACEFUL_EXIT) {
                    errln!("warning: failed to stop '{name}': {error}");
                }
            }
            Err(_) => {
                errln!("warning: '{name}' is still busy; terminating its process group");
                if pid != 0
                    && let Err(error) = platform::terminate_group(pid)
                {
                    errln!("warning: failed to stop '{name}': {error}");
                }
            }
        }
        Ok(true)
    }

    /// Is this server running right now?
    pub fn is_running(&self, name: &str) -> bool {
        read_lock(&self.registry)
            .backends
            .get(name)
            .is_some_and(|backend| backend.alive)
    }

    /// Has this hub ever been given this server, running or not?
    ///
    /// Lets `stop` tell a typo ("unknown server") from a staged server that was simply
    /// never started ("was not running").
    pub fn knows(&self, name: &str) -> bool {
        read_lock(&self.registry).backends.contains_key(name)
    }

    /// Every backend, its tool count and whether it is still running.
    pub fn summarize(&self) -> Vec<(String, usize, bool)> {
        read_lock(&self.registry)
            .backends
            .iter()
            .map(|(name, backend)| (name.clone(), backend.tools, backend.alive))
            .collect()
    }

    pub fn statuses(&self) -> Vec<ServerStatus> {
        read_lock(&self.registry)
            .backends
            .iter()
            .map(|(name, backend)| ServerStatus {
                name: name.clone(),
                tool_count: backend.tools,
                running: backend.alive,
                stopped: backend.stopped,
            })
            .collect()
    }

    pub fn tool_count(&self) -> usize {
        read_lock(&self.registry).tools.len()
    }

    /// How many tool calls this hub has forwarded since it started.
    pub fn calls(&self) -> u64 {
        self.calls.load(Ordering::Relaxed)
    }
}

impl Drop for Hub {
    /// Backstop for early exits (startup errors, panics): a hub never leaves its
    /// backend servers running. `shutdown` already drained them in the normal path.
    fn drop(&mut self) {
        let mut registry = write_lock(&self.registry);
        for (_, backend) in std::mem::take(&mut registry.backends) {
            match backend.server.try_lock() {
                Ok(mut server) => {
                    let _ = server.shutdown(Duration::from_millis(250));
                }
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    let mut server = poisoned.into_inner();
                    let _ = server.shutdown(Duration::from_millis(250));
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    let _ = platform::terminate_group(backend.pid);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_oversized_backend_line_is_refused_and_the_stream_resyncs() {
        let input = b"short\n0123456789abcdef\nnext\n";
        let mut reader = BufReader::new(&input[..]);
        let mut line = Vec::new();

        assert!(matches!(
            read_capped_line(&mut reader, &mut line, 8),
            Ok(CappedLine::Line)
        ));
        assert_eq!(line, b"short\n");
        assert!(matches!(
            read_capped_line(&mut reader, &mut line, 8),
            Ok(CappedLine::TooLong)
        ));
        assert!(matches!(
            read_capped_line(&mut reader, &mut line, 8),
            Ok(CappedLine::Line)
        ));
        assert_eq!(line, b"next\n");
    }

    #[test]
    fn the_message_queue_is_bounded_by_bytes() {
        let queue = MessageQueue::new(10);
        assert!(matches!(
            queue.push("12345".to_string()),
            PushOutcome::Accepted
        ));
        assert!(matches!(
            queue.push("67890".to_string()),
            PushOutcome::Accepted
        ));
        assert!(matches!(queue.push("x".to_string()), PushOutcome::Dropped));
        assert_eq!(queue.recv(None).unwrap(), "12345");

        // An idle queue still accepts one big response, so a large tool result does
        // not turn into a timeout.
        let queue = MessageQueue::new(10);
        assert!(matches!(queue.push("x".repeat(100)), PushOutcome::Accepted));
        assert_eq!(queue.recv(None).unwrap().len(), 100);

        queue.close();
        assert!(matches!(queue.recv(None), Err(RecvError::Closed)));
    }

    #[test]
    fn a_configured_prefix_always_applies() {
        assert_eq!(
            exposed_tool_name("github", Some("gh"), "search", |_| false),
            "gh_search"
        );
    }

    #[test]
    fn colliding_tool_names_get_the_server_name() {
        let taken = |candidate: &str| candidate == "search";
        assert_eq!(
            exposed_tool_name("github", None, "search", taken),
            "github_search"
        );
    }

    #[test]
    fn colliding_prefixed_names_keep_the_prefix() {
        let taken = |candidate: &str| candidate == "gh_search";
        assert_eq!(
            exposed_tool_name("github", Some("gh"), "search", taken),
            "github_gh_search"
        );
    }

    #[test]
    fn a_third_collision_still_produces_a_unique_name() {
        let taken = |candidate: &str| matches!(candidate, "search" | "github_search");
        assert_eq!(
            exposed_tool_name("github", None, "search", taken),
            "github_search_2"
        );
    }

    #[test]
    fn protocol_versions_are_negotiated() {
        assert_eq!(negotiate_protocol_version(Some("2024-11-05")), "2024-11-05");
        assert_eq!(
            negotiate_protocol_version(Some("1999-01-01")),
            HANDSHAKE_PROTOCOL_VERSIONS[0]
        );
        assert_eq!(
            negotiate_protocol_version(None),
            HANDSHAKE_PROTOCOL_VERSIONS[0]
        );
        assert!(protocol_version_supported("2026-07-28"));
        assert!(!protocol_version_supported("1999-01-01"));
    }

    #[test]
    fn requests_without_an_id_get_an_error_rather_than_silence() {
        let hub = Hub::new();
        let response = hub
            .handle(&json!({ "jsonrpc": "2.0", "method": "tools/list" }))
            .expect("a request must be answered");
        assert_eq!(response["id"], Value::Null);
        assert_eq!(response["error"]["code"], json!(errors::INVALID_REQUEST));
    }

    #[test]
    fn notifications_are_never_answered() {
        let hub = Hub::new();
        for method in ["notifications/initialized", "notifications/cancelled"] {
            assert!(
                hub.handle(&json!({ "jsonrpc": "2.0", "method": method }))
                    .is_none(),
                "{method} must not be answered"
            );
        }
    }

    #[test]
    fn unknown_methods_and_tools_are_reported() {
        let hub = Hub::new();
        let unknown_method = hub
            .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "resources/list" }))
            .expect("a request must be answered");
        assert_eq!(
            unknown_method["error"]["code"],
            json!(errors::METHOD_NOT_FOUND)
        );

        let unknown_tool = hub
            .handle(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "nope" }
            }))
            .expect("a request must be answered");
        assert_eq!(
            unknown_tool["error"]["code"],
            json!(errors::METHOD_NOT_FOUND)
        );
    }

    #[test]
    fn initialize_echoes_a_known_revision() {
        let hub = Hub::new();
        let response = hub
            .handle(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-06-18" }
            }))
            .expect("a request must be answered");
        assert_eq!(response["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(response["result"]["serverInfo"]["name"], "mcp-ctl");
    }

    #[test]
    fn withdrawing_one_backend_leaves_the_others_published() {
        let mut registry = Registry::default();
        let definitions = vec![json!({ "name": "echo" }), json!({ "name": "slow" })];
        registry.publish("alpha", None, None, &definitions);
        registry.publish("beta", None, None, &definitions);
        // Collisions are qualified with the server name, so nothing was dropped.
        assert_eq!(registry.routes.len(), 4);
        assert!(registry.routes.contains_key("beta_echo"));

        registry.withdraw(&BTreeSet::from(["alpha".to_string()]));

        // Alpha's route *and* its definition are gone: a listed tool with no route
        // would be unanswerable, and a route with no definition invisible.
        assert_eq!(registry.routes.len(), 2);
        assert!(!registry.routes.contains_key("echo"));
        assert!(registry.routes.contains_key("beta_echo"));
        assert_eq!(registry.tools.len(), 2);
        let listed: Vec<&str> = registry
            .tools
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        assert_eq!(listed, vec!["beta_echo", "beta_slow"]);
    }

    #[test]
    fn a_stopped_server_is_known_but_not_running() {
        let hub = Hub::new();
        assert!(!hub.is_running("alpha"));
        assert!(!hub.knows("alpha"));
        // Stopping something this hub never had is reported rather than ignored.
        assert!(hub.stop_backend("alpha").is_err());
    }

    #[test]
    fn tool_descriptions_are_tagged_with_the_profile_server_name() {
        let mut registry = Registry::default();
        let definitions = vec![
            json!({ "name": "click", "description": "Click an element" }),
            json!({ "name": "kept", "description": "[chrome-devtools-lounge] already tagged" }),
            json!({ "name": "indented", "description": "  [chrome-devtools-lounge] already tagged" }),
            json!({ "name": "glued", "description": "[chrome-devtools-lounge]already tagged" }),
            json!({ "name": "different", "description": "[chrome-devtools-lounge-2] other tag" }),
            json!({ "name": "bare" }),
            json!({ "name": "blank", "description": "  \n\t " }),
            json!({ "name": "null", "description": null }),
        ];
        registry.publish("chrome-devtools-lounge", Some("lounge"), None, &definitions);
        let description = |registry: &Registry, name: &str| {
            registry
                .tools
                .iter()
                .find(|tool| tool["name"] == json!(name))
                .and_then(|tool| tool["description"].as_str())
                .map(str::to_string)
                .unwrap_or_else(|| panic!("missing tool {name}"))
        };
        assert_eq!(
            description(&registry, "lounge_click"),
            "[chrome-devtools-lounge] Click an element"
        );
        assert_eq!(
            description(&registry, "lounge_kept"),
            "[chrome-devtools-lounge] already tagged"
        );
        assert_eq!(
            description(&registry, "lounge_indented"),
            "[chrome-devtools-lounge] already tagged"
        );
        assert_eq!(
            description(&registry, "lounge_glued"),
            "[chrome-devtools-lounge] already tagged"
        );
        assert_eq!(
            description(&registry, "lounge_different"),
            "[chrome-devtools-lounge] [chrome-devtools-lounge-2] other tag"
        );
        assert_eq!(
            description(&registry, "lounge_bare"),
            "[chrome-devtools-lounge]"
        );
        assert_eq!(
            description(&registry, "lounge_blank"),
            "[chrome-devtools-lounge]"
        );
        assert_eq!(
            description(&registry, "lounge_null"),
            "[chrome-devtools-lounge]"
        );

        let mut registry = Registry::default();
        registry.publish(
            "alpha",
            None,
            None,
            &[
                json!({ "name": "exact", "description": "[alpha]" }),
                json!({ "name": "prefix", "description": "[alpha-2] foo" }),
                json!({ "name": "spaced", "description": "  [alpha]  already" }),
            ],
        );
        assert_eq!(description(&registry, "exact"), "[alpha]");
        assert_eq!(description(&registry, "prefix"), "[alpha] [alpha-2] foo");
        assert_eq!(description(&registry, "spaced"), "[alpha] already");
    }

    #[test]
    fn handshake_metadata_preserves_exact_instructions() {
        let result = json!({
            "instructions": "  # Title\nBody  \n",
            "serverInfo": { "name": "alpha" }
        });
        let (instructions, server_info) = handshake_metadata(&result);
        assert_eq!(instructions.as_deref(), Some("  # Title\nBody  \n"));
        assert_eq!(server_info, Some(json!({ "name": "alpha" })));
        assert_eq!(
            handshake_metadata(&json!({ "instructions": "  \n\t " })).0,
            None
        );
    }

    #[test]
    fn the_catalog_tool_name_is_reserved_only_when_enabled() {
        let definitions = vec![json!({
            "name": CATALOG_TOOL_NAME,
            "description": "A backend tool with the reserved name"
        })];
        let mut registry = Registry::default();
        registry.publish("alpha", None, None, &definitions);
        assert!(registry.routes.contains_key("alpha_mcp_ctl_servers"));
        assert!(!registry.routes.contains_key(CATALOG_TOOL_NAME));
        let tool = registry
            .tools
            .iter()
            .find(|tool| tool["name"] == json!("alpha_mcp_ctl_servers"))
            .expect("renamed tool");
        assert_eq!(
            tool["description"],
            json!("[alpha] A backend tool with the reserved name")
        );

        let mut registry = Registry {
            catalog_tool: false,
            ..Registry::default()
        };
        registry.publish("alpha", None, None, &definitions);
        assert!(registry.routes.contains_key(CATALOG_TOOL_NAME));
    }

    #[test]
    fn summaries_skip_headings_and_rules_and_truncate_on_char_boundaries() {
        assert_eq!(
            first_meaningful_instruction_line("# Title\n\n---\nDo the thing\nmore detail"),
            Some("Do the thing".to_string())
        );
        assert_eq!(
            first_meaningful_instruction_line("# Only Heading\n## Second"),
            Some("Only Heading".to_string())
        );
        assert_eq!(
            first_meaningful_instruction_line("# Title\n---"),
            Some("Title".to_string())
        );
        assert_eq!(first_meaningful_instruction_line("---\n==="), None);

        let long = "é".repeat(200);
        let summary = summarize(&long);
        assert_eq!(summary.chars().count(), SUMMARY_MAX_CHARS);
        assert!(summary.ends_with("..."));
        assert_eq!(summarize("  a\n\tb  "), "a b");
        assert!(!exceeds_summary_limit(&"a".repeat(SUMMARY_MAX_CHARS)));
        assert!(exceeds_summary_limit(&"a".repeat(SUMMARY_MAX_CHARS + 1)));
    }

    #[test]
    fn a_long_single_line_instruction_needs_the_full_instructions_note() {
        let view = ServerView {
            name: "alpha".to_string(),
            state: ServerState::Running,
            tool_count: 1,
            prefix: None,
            description: None,
            instructions: Some("x".repeat(SUMMARY_MAX_CHARS + 1)),
            server_info: None,
            tools: vec!["alpha_echo".to_string()],
        };
        assert!(needs_full_instructions_note(&view, true));
        assert!(!needs_full_instructions_note(&view, false));
        assert!(!needs_full_instructions_note(
            &ServerView {
                instructions: Some("x".repeat(SUMMARY_MAX_CHARS)),
                ..view
            },
            true
        ));
    }

    #[test]
    fn the_first_instruction_line_never_contains_a_newline() {
        let servers = configured(&[("bad\nname", json!({ "command": "true", "serve": false }))]);
        let hub = Hub::new();
        hub.sync_catalog(&servers);
        let response = hub
            .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
            .expect("a request must be answered");
        let instructions = response["result"]["instructions"].as_str().unwrap();
        let first_line = instructions.lines().next().unwrap();
        assert!(first_line.contains("idle: bad name"), "{first_line}");
    }

    fn configured(entries: &[(&str, Value)]) -> BTreeMap<String, McpServer> {
        entries
            .iter()
            .map(|(name, value)| {
                (
                    (*name).to_string(),
                    serde_json::from_value(value.clone()).expect("a valid server entry"),
                )
            })
            .collect()
    }

    #[test]
    fn idle_servers_are_advertised_only_when_local() {
        let servers = configured(&[
            ("alpha", json!({ "command": "true", "serve": false })),
            (
                "beta",
                json!({ "command": "true", "description": "Beta tooling" }),
            ),
            (
                "disabled",
                json!({ "command": "true", "enabled": false, "description": "Hidden" }),
            ),
        ]);
        let hub = Hub::new();
        hub.sync_catalog(&servers);
        let response = hub
            .handle(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {}
            }))
            .expect("a request must be answered");
        let instructions = response["result"]["instructions"]
            .as_str()
            .expect("local hub instructions");
        assert!(
            instructions.starts_with(
                "MCP hub serving 0 active servers; idle: alpha, beta. Tool descriptions start with [server]; call mcp_ctl_servers for server details and usage instructions."
            ),
            "{instructions}"
        );
        assert!(
            instructions
                .contains("- alpha (idle) — start locally with: mcp-ctl server start alpha"),
            "{instructions}"
        );
        assert!(
            instructions.contains(
                "- beta (idle): Beta tooling — start locally with: mcp-ctl server start beta"
            ),
            "{instructions}"
        );
        assert!(!instructions.contains("disabled"), "{instructions}");

        let discover = hub
            .handle(&json!({ "jsonrpc": "2.0", "id": 2, "method": "server/discover" }))
            .expect("a request must be answered");
        assert_eq!(discover["result"]["instructions"], json!(instructions));

        let exposed = Hub::with_options(HubOptions {
            catalog_tool: true,
            local_only: false,
        });
        exposed.sync_catalog(&servers);
        let response = exposed
            .handle(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "initialize",
                "params": {}
            }))
            .expect("a request must be answered");
        assert!(response["result"].get("instructions").is_none());
        let discover = exposed
            .handle(&json!({ "jsonrpc": "2.0", "id": 4, "method": "server/discover" }))
            .expect("a request must be answered");
        assert!(discover["result"].get("instructions").is_none());

        let roster = exposed
            .handle(&json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": CATALOG_TOOL_NAME, "arguments": {} }
            }))
            .expect("a request must be answered");
        assert_eq!(roster["result"]["structuredContent"]["servers"], json!([]));
        assert!(
            roster["result"]["structuredContent"]
                .get("start_hint")
                .is_none()
        );
    }

    #[test]
    fn catalog_tool_is_listed_read_only_validates_arguments_and_can_be_disabled() {
        let hub = Hub::new();
        let listing = hub
            .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .expect("a request must be answered");
        let tools = listing["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], json!(CATALOG_TOOL_NAME));
        assert_eq!(tools[0]["annotations"]["readOnlyHint"], json!(true));
        assert_eq!(hub.tool_count(), 0);

        let invalid = |arguments: Value| {
            let response = hub
                .handle(&json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": { "name": CATALOG_TOOL_NAME, "arguments": arguments }
                }))
                .expect("a request must be answered");
            assert_eq!(response["error"]["code"], json!(errors::INVALID_PARAMS));
        };
        invalid(json!([]));
        invalid(json!({ "other": true }));
        invalid(json!({ "server": 5 }));

        let unknown = hub
            .handle(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": CATALOG_TOOL_NAME, "arguments": { "server": "nope" } }
            }))
            .expect("a request must be answered");
        assert_eq!(unknown["result"]["isError"], json!(true));
        let text = unknown["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("Unknown server 'nope'"), "{text}");

        let disabled = Hub::with_options(HubOptions {
            catalog_tool: false,
            local_only: true,
        });
        let listing = disabled
            .handle(&json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/list" }))
            .expect("a request must be answered");
        assert_eq!(listing["result"]["tools"], json!([]));
        let call = disabled
            .handle(&json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": CATALOG_TOOL_NAME, "arguments": {} }
            }))
            .expect("a request must be answered");
        assert_eq!(call["error"]["code"], json!(errors::METHOD_NOT_FOUND));
    }
}
