//! Minimal local web UI for `sync-cli` — proves "any UI can read it" (plan
//! §7 Phase 6) by spawning `sync-cli` as a subprocess and streaming its
//! JSONL stdout to a browser over plain HTTP polling. No `sync-core`/FFI
//! dependency here at all: this crate only ever shells out to the CLI,
//! exactly like a UI in any other language would.
//!
//! POC harness — single-process, in-memory job store, no auth, localhost
//! only. Not a real UI.

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::Deserialize;
use serde_json::{Value, json};
use tiny_http::{Header, Method, Response, Server};

struct Job {
    events: Vec<Value>,
    done: bool,
}

type Jobs = Arc<Mutex<HashMap<u64, Job>>>;

static NEXT_JOB_ID: AtomicU64 = AtomicU64::new(1);

/// Resolves the `sync-cli` binary path: `SYNC_CLI_PATH` env var override, or
/// the sibling crate's debug build by default (`../sync-cli/target/debug/`,
/// relative to this crate's own manifest dir at compile time).
fn sync_cli_path() -> PathBuf {
    if let Ok(p) = std::env::var("SYNC_CLI_PATH") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("sync-cli")
        .join("target")
        .join("debug")
        .join("sync-cli")
}

/// Runs `sync-cli` to completion and parses every stdout line as JSON — for
/// short-lived read-only calls (`remotes list`), not transfers.
fn run_sync_cli(args: &[&str]) -> Result<Vec<Value>, String> {
    let bin = sync_cli_path();
    let output = Command::new(&bin)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run sync-cli at {}: {e}", bin.display()))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(stdout
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect())
}

fn main() {
    let bin = sync_cli_path();
    if !bin.exists() {
        eprintln!(
            "warning: sync-cli binary not found at {} — build it first \
             (cd ../sync-cli && cargo build), or set SYNC_CLI_PATH",
            bin.display()
        );
    }

    let jobs: Jobs = Arc::new(Mutex::new(HashMap::new()));
    let addr = "127.0.0.1:7878";
    let server = Server::http(addr).expect("failed to bind http server");
    println!("sync-web listening on http://{addr}");

    for request in server.incoming_requests() {
        let jobs = Arc::clone(&jobs);
        std::thread::spawn(move || {
            if let Err(e) = handle(request, jobs) {
                eprintln!("request error: {e}");
            }
        });
    }
}

fn handle(request: tiny_http::Request, jobs: Jobs) -> std::io::Result<()> {
    let method = request.method().clone();
    let url = request.url().to_string();
    let path = url.split('?').next().unwrap_or("").to_string();
    let query = url.split_once('?').map(|(_, q)| q.to_string()).unwrap_or_default();

    match (method, path.as_str()) {
        (Method::Get, "/") => serve_index(request),
        (Method::Get, "/api/remotes") => serve_remotes(request),
        (Method::Post, "/api/transfer") => start_transfer(request, jobs),
        (Method::Get, "/api/transfer") => transfer_events(request, &query, &jobs),
        (m, p) => {
            let body = format!("not found: {m:?} {p}");
            request.respond(Response::from_string(body).with_status_code(404))
        }
    }
}

fn json_header() -> Header {
    Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap()
}

fn json_response(body: Value, status: u16) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_string(body.to_string())
        .with_header(json_header())
        .with_status_code(status)
}

fn serve_index(request: tiny_http::Request) -> std::io::Result<()> {
    let html = include_str!("static/index.html");
    let header = Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..]).unwrap();
    request.respond(Response::from_string(html).with_header(header))
}

fn serve_remotes(request: tiny_http::Request) -> std::io::Result<()> {
    match run_sync_cli(&["remotes", "list"]) {
        Ok(events) => {
            let names: Vec<&str> = events
                .iter()
                .filter_map(|e| e.get("remote").and_then(Value::as_str))
                .collect();
            request.respond(json_response(json!({ "remotes": names }), 200))
        }
        Err(e) => request.respond(json_response(json!({ "error": e }), 500)),
    }
}

#[derive(Deserialize)]
struct TransferReq {
    src: String,
    dst: String,
}

fn start_transfer(mut request: tiny_http::Request, jobs: Jobs) -> std::io::Result<()> {
    let mut body = String::new();
    request.as_reader().read_to_string(&mut body)?;

    let req: TransferReq = match serde_json::from_str(&body) {
        Ok(r) => r,
        Err(e) => {
            return request.respond(json_response(json!({ "error": format!("bad request: {e}") }), 400));
        }
    };

    let job_id = NEXT_JOB_ID.fetch_add(1, Ordering::SeqCst);
    jobs.lock().unwrap().insert(job_id, Job { events: Vec::new(), done: false });

    let bin = sync_cli_path();
    let jobs_bg = Arc::clone(&jobs);
    std::thread::spawn(move || run_transfer_job(job_id, bin, req, jobs_bg));

    request.respond(json_response(json!({ "job_id": job_id }), 200))
}

/// Runs `sync-cli backup <src> <dst>` and appends each parsed JSONL line to
/// the job's event log as it arrives, so pollers see live progress instead
/// of only the final result. `backup` is used for both directions — it's
/// just `sync/copy src dst` under the hood, and the caller already put
/// whichever side is the remote into `dst` (see index.html's direction
/// toggle) — `sync-cli` itself has no separate `restore` subcommand.
fn run_transfer_job(job_id: u64, bin: PathBuf, req: TransferReq, jobs: Jobs) {
    let push_event = |event: Value| {
        let mut jobs = jobs.lock().unwrap();
        if let Some(job) = jobs.get_mut(&job_id) {
            job.events.push(event);
        }
    };
    let mark_done = || {
        let mut jobs = jobs.lock().unwrap();
        if let Some(job) = jobs.get_mut(&job_id) {
            job.done = true;
        }
    };

    let child = Command::new(&bin)
        .arg("backup")
        .arg(&req.src)
        .arg(&req.dst)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();

    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            push_event(json!({
                "event": "error",
                "job_id": null,
                "message": format!("failed to start sync-cli: {e}"),
            }));
            mark_done();
            return;
        }
    };

    if let Some(stdout) = child.stdout.take() {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Ok(event) = serde_json::from_str::<Value>(&line) {
                push_event(event);
            }
        }
    }

    let _ = child.wait();
    mark_done();
}

fn transfer_events(request: tiny_http::Request, query: &str, jobs: &Jobs) -> std::io::Result<()> {
    let params = parse_query(query);
    let id: u64 = match params.get("id").and_then(|s| s.parse().ok()) {
        Some(id) => id,
        None => return request.respond(json_response(json!({ "error": "missing id" }), 400)),
    };
    let since: usize = params.get("since").and_then(|s| s.parse().ok()).unwrap_or(0);

    let jobs = jobs.lock().unwrap();
    let body = match jobs.get(&id) {
        Some(job) => {
            let new_events: Vec<&Value> = job.events.iter().skip(since).collect();
            json!({ "events": new_events, "next": job.events.len(), "done": job.done })
        }
        None => json!({ "error": "unknown job id" }),
    };
    drop(jobs);
    request.respond(json_response(body, 200))
}

fn parse_query(query: &str) -> HashMap<String, String> {
    query
        .split('&')
        .filter_map(|kv| {
            let mut it = kv.splitn(2, '=');
            let k = it.next()?;
            let v = it.next().unwrap_or("");
            Some((k.to_string(), v.to_string()))
        })
        .collect()
}
