//! Localhost web UI.
//!
//! The server binds to 127.0.0.1 on an ephemeral port. Every URL contains a
//! random session token. Requests are rejected unless the peer is loopback,
//! the Host header matches the bound port, the Origin header (required for
//! anything other than a top-level GET) matches that origin, and
//! `Sec-Fetch-Site` is not a cross-site browser request.

use crate::crypto::{self, zeroize_bytes};
use crate::vault::{AttributeValue, PublicService, Session};
use rand::RngExt;
use serde::Deserialize;
use serde_json::json;
use std::io::{Cursor, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use tiny_http::{Header, Request, Response, Server};

const BIND_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;
const PAGE_HTML: &str = include_str!("web_page.html");
const MAX_BODY: usize = 2 * 1024 * 1024;

type WebResponse = Response<Cursor<Vec<u8>>>;

pub(crate) struct RunningWeb {
    pub(crate) url: String,
    #[cfg_attr(not(test), allow(dead_code))]
    token: String,
    pub(crate) bound: SocketAddr,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for RunningWeb {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RunningWeb")
            .field("bound", &self.bound)
            .finish_non_exhaustive()
    }
}

impl RunningWeb {
    pub(crate) fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for RunningWeb {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub(crate) fn spawn(session: Arc<Mutex<Session>>) -> Result<RunningWeb, String> {
    let server = Server::http(SocketAddr::from((BIND_IP, 0))).map_err(|err| err.to_string())?;
    let bound = server
        .server_addr()
        .to_ip()
        .ok_or_else(|| "web UI did not bind a TCP address".to_string())?;
    if bound.ip() != IpAddr::V4(BIND_IP) || bound.port() == 0 {
        return Err("refusing to listen on anything except 127.0.0.1".to_string());
    }

    let token = random_token();
    let url = format!("http://127.0.0.1:{}/s/{token}/", bound.port());
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&shutdown);
    let expected = token.clone();
    let port = bound.port();
    let thread = std::thread::Builder::new()
        .name("sdrowssap-web".to_string())
        .spawn(move || serve(server, session, expected, port, flag))
        .map_err(|err| err.to_string())?;

    Ok(RunningWeb {
        url,
        token,
        bound,
        shutdown,
        thread: Some(thread),
    })
}

/// Serve until Ctrl-C, then clear decrypted vault data.
pub(crate) fn run_blocking() -> Result<(), String> {
    let session = Arc::new(Mutex::new(Session::open_default()));
    let mut running = spawn(Arc::clone(&session))?;
    announce_url(&running.url);
    let _ = open_browser(&running.url);

    let (tx, rx) = std::sync::mpsc::channel();
    if let Err(err) = ctrlc::set_handler(move || {
        let _ = tx.send(());
    }) {
        running.shutdown();
        clear_session(&session);
        return Err(err.to_string());
    }
    let _ = rx.recv();
    running.shutdown();
    clear_session(&session);
    Ok(())
}

pub(crate) fn announce_url(url: &str) {
    let mut stdout = std::io::stdout().lock();
    let _ = writeln!(stdout, "Web UI: {url}");
    let _ = stdout.flush();
}

pub(crate) fn open_browser(url: &str) -> bool {
    if !url.starts_with("http://127.0.0.1:") || url_has_unsafe_chars(url) {
        return false;
    }
    let mut command = browser_command(url);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    match command.spawn() {
        Ok(mut child) => {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            true
        }
        Err(_) => false,
    }
}

fn clear_session(session: &Mutex<Session>) {
    let mut guard = session.lock().unwrap_or_else(|err| err.into_inner());
    guard.logout_web();
    guard.logout_desktop();
}

fn url_has_unsafe_chars(url: &str) -> bool {
    !url.chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, ':' | '/' | '.'))
}

#[cfg(windows)]
fn browser_command(url: &str) -> Command {
    let mut command = Command::new("cmd");
    command.args(["/C", "start", "", url]);
    command
}

#[cfg(target_os = "macos")]
fn browser_command(url: &str) -> Command {
    let mut command = Command::new("open");
    command.arg(url);
    command
}

#[cfg(all(unix, not(target_os = "macos")))]
fn browser_command(url: &str) -> Command {
    let mut command = Command::new("xdg-open");
    command.arg(url);
    command
}

fn serve(
    server: Server,
    session: Arc<Mutex<Session>>,
    token: String,
    port: u16,
    shutdown: Arc<AtomicBool>,
) {
    loop {
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        match server.recv_timeout(Duration::from_millis(200)) {
            Ok(Some(mut request)) => {
                if shutdown.load(Ordering::SeqCst) {
                    let _ = request.respond(plain(503, "Shutting down"));
                    break;
                }
                let response = handle(&session, &token, port, &mut request);
                let _ = request.respond(response);
            }
            Ok(None) => {}
            Err(_) => {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
            }
        }
    }
}

enum Access {
    Allow(String),
    Redirect,
    Deny(u16),
}

fn handle(session: &Mutex<Session>, token: &str, port: u16, request: &mut Request) -> WebResponse {
    let after = match access(request, token, port) {
        Access::Deny(status) => {
            return plain(
                status,
                if status == 403 {
                    "Forbidden"
                } else {
                    "Not found"
                },
            );
        }
        Access::Redirect => return redirect(&format!("/s/{token}/")),
        Access::Allow(after) => after,
    };

    let method = request.method().as_str();
    match (method, after.as_str()) {
        ("GET" | "HEAD", "") => html_page(),
        ("GET" | "HEAD", "api/status") => status(session),
        ("GET" | "HEAD", "api/services") => list_services(session),
        ("POST", "api/unlock") => unlock(session, request),
        ("POST", "api/logout") => logout(session),
        ("POST", "api/reveal") => reveal(session, request),
        ("POST", "api/services") => save_service(session, request),
        ("POST", "api/delete") => delete_service(session, request),
        ("POST", "api/service") => service_for_edit(session, request),
        ("POST", "api/change-password") => change_password(session, request),
        _ => plain(404, "Not found"),
    }
}

fn access(request: &Request, token: &str, port: u16) -> Access {
    let loopback = request
        .remote_addr()
        .map(|addr| addr.ip().is_loopback())
        .unwrap_or(false);
    if !loopback {
        return Access::Deny(403);
    }
    if !host_is_allowed(header_value(request, "Host").unwrap_or(""), port) {
        return Access::Deny(403);
    }
    let safe = method_is_safe(request.method().as_str());
    if !origin_is_allowed(header_value(request, "Origin"), port, safe) {
        return Access::Deny(403);
    }
    if !sec_fetch_site_allowed(header_value(request, "Sec-Fetch-Site")) {
        return Access::Deny(403);
    }

    let (path, _) = split_url(request.url());
    let Some((provided, after, had_slash)) = session_parts(path) else {
        return Access::Deny(404);
    };
    if !token_matches(provided, token) {
        return Access::Deny(404);
    }
    if !had_slash && after.is_empty() {
        return Access::Redirect;
    }
    let after = after.strip_suffix('/').unwrap_or(after);
    Access::Allow(after.to_string())
}

fn status(session: &Mutex<Session>) -> WebResponse {
    let unlocked = with_session(session, |vault| vault.web_is_unlocked());
    json_response(200, json!({ "unlocked": unlocked }))
}

fn list_services(session: &Mutex<Session>) -> WebResponse {
    match with_session(session, |vault| vault.list_web()) {
        Ok(services) => json_response(200, services_json(&services)),
        Err(err) => json_error(401, err),
    }
}

fn unlock(session: &Mutex<Session>, request: &mut Request) -> WebResponse {
    let mut body: UnlockBody = match read_json(request) {
        Ok(body) => body,
        Err(err) => return json_error(400, err),
    };
    let result = with_session(session, |vault| vault.unlock_web(&body.password));
    zeroize_secret(&mut body.password);
    match result {
        Ok(()) => json_response(200, json!({ "ok": true })),
        Err(err) => {
            let status = if err.contains("Incorrect") { 401 } else { 400 };
            json_error(status, err)
        }
    }
}

fn logout(session: &Mutex<Session>) -> WebResponse {
    with_session(session, |vault| vault.logout_web());
    json_response(200, json!({ "ok": true }))
}

fn reveal(session: &Mutex<Session>, request: &mut Request) -> WebResponse {
    let body: RevealBody = match read_json(request) {
        Ok(body) => body,
        Err(err) => return json_error(400, err),
    };
    match with_session(session, |vault| vault.reveal_web(&body.service, body.field)) {
        Ok(value) => {
            let response = json_response(200, json!({ "value": value }));
            // `value` is copied into the response body, which is the point of reveal.
            response
        }
        Err(err) => json_error(if err == "Locked." { 401 } else { 404 }, err),
    }
}

fn save_service(session: &Mutex<Session>, request: &mut Request) -> WebResponse {
    let body: SaveBody = match read_json(request) {
        Ok(body) => body,
        Err(err) => return json_error(400, err),
    };
    let fields: Vec<AttributeValue> = body
        .fields
        .into_iter()
        .map(|field| AttributeValue {
            attribute: field.attribute,
            value: field.value,
        })
        .collect();
    let replacing = body.replacing.as_deref();
    match with_session(session, |vault| {
        vault.upsert_web(&body.name, &fields, replacing)
    }) {
        Ok(()) => json_response(200, json!({ "ok": true })),
        Err(err) => json_error(if err == "Locked." { 401 } else { 400 }, err),
    }
}

fn delete_service(session: &Mutex<Session>, request: &mut Request) -> WebResponse {
    let body: NameBody = match read_json(request) {
        Ok(body) => body,
        Err(err) => return json_error(400, err),
    };
    match with_session(session, |vault| vault.delete_web(&body.name)) {
        Ok(()) => json_response(200, json!({ "ok": true })),
        Err(err) => json_error(if err == "Locked." { 401 } else { 404 }, err),
    }
}

fn service_for_edit(session: &Mutex<Session>, request: &mut Request) -> WebResponse {
    let body: NameBody = match read_json(request) {
        Ok(body) => body,
        Err(err) => return json_error(400, err),
    };
    match with_session(session, |vault| vault.fields_for_edit(&body.name)) {
        Ok(fields) => json_response(
            200,
            json!({
                "name": body.name,
                "fields": fields.iter().map(|field| json!({
                    "attribute": field.attribute,
                    "value": field.value,
                })).collect::<Vec<_>>(),
            }),
        ),
        Err(err) => json_error(if err == "Locked." { 401 } else { 404 }, err),
    }
}

fn change_password(session: &Mutex<Session>, request: &mut Request) -> WebResponse {
    let mut body: PasswordBody = match read_json(request) {
        Ok(body) => body,
        Err(err) => return json_error(400, err),
    };
    let result = with_session(session, |vault| {
        vault.change_master_password_web(&body.password, &body.confirm)
    });
    zeroize_secret(&mut body.password);
    zeroize_secret(&mut body.confirm);
    match result {
        Ok(Some(message)) => json_response(200, json!({ "ok": true, "message": message })),
        Ok(None) => json_error(400, "Could not change the master password.".to_string()),
        Err(err) => json_error(if err == "Locked." { 401 } else { 400 }, err),
    }
}

fn services_json(services: &[PublicService]) -> serde_json::Value {
    json!({
        "services": services.iter().map(|service| {
            json!({
                "name": service.name,
                "fields": service.fields.iter().map(|field| {
                    json!({
                        "attribute": field.attribute,
                        "masked": field.masked,
                    })
                }).collect::<Vec<_>>(),
            })
        }).collect::<Vec<_>>(),
    })
}

fn with_session<T>(session: &Mutex<Session>, f: impl FnOnce(&mut Session) -> T) -> T {
    let mut guard = session.lock().unwrap_or_else(|err| err.into_inner());
    f(&mut guard)
}

fn read_json<T: for<'de> Deserialize<'de>>(request: &mut Request) -> Result<T, String> {
    let mut bytes = read_body(request)?;
    let parsed = serde_json::from_slice(&bytes).map_err(|_| "Invalid request.".to_string());
    zeroize_bytes(&mut bytes);
    parsed
}

fn read_body(request: &mut Request) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let reader = request.as_reader();
    loop {
        if buf.len() > MAX_BODY {
            zeroize_bytes(&mut buf);
            return Err("Request is too large.".to_string());
        }
        match std::io::Read::read(reader, &mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => {
                zeroize_bytes(&mut buf);
                return Err("Could not read the request.".to_string());
            }
        }
    }
    if buf.len() > MAX_BODY {
        zeroize_bytes(&mut buf);
        return Err("Request is too large.".to_string());
    }
    Ok(buf)
}

fn zeroize_secret(value: &mut String) {
    crypto::zeroize_string(value);
}

fn html_page() -> WebResponse {
    response(
        200,
        "text/html; charset=utf-8",
        PAGE_HTML.as_bytes().to_vec(),
    )
}

fn json_response(status: u16, value: serde_json::Value) -> WebResponse {
    response(
        status,
        "application/json; charset=utf-8",
        value.to_string().into_bytes(),
    )
}

fn json_error(status: u16, message: String) -> WebResponse {
    json_response(status, json!({ "error": message }))
}

fn plain(status: u16, body: &str) -> WebResponse {
    response(
        status,
        "text/plain; charset=utf-8",
        body.as_bytes().to_vec(),
    )
}

fn redirect(location: &str) -> WebResponse {
    let mut response = plain(302, "");
    response.add_header(static_header("Location", location));
    response
}

fn response(status: u16, content_type: &str, body: Vec<u8>) -> WebResponse {
    let mut response = Response::from_data(body).with_status_code(status);
    response.add_header(static_header("Content-Type", content_type));
    response.add_header(static_header("Cache-Control", "no-store"));
    response.add_header(static_header("X-Content-Type-Options", "nosniff"));
    response.add_header(static_header("Referrer-Policy", "no-referrer"));
    response.add_header(static_header("X-Frame-Options", "DENY"));
    response.add_header(static_header("Cross-Origin-Resource-Policy", "same-origin"));
    response.add_header(static_header(
        "Content-Security-Policy",
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    ));
    response
}

fn static_header(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("header is ASCII")
}

fn header_value<'a>(request: &'a Request, name: &'static str) -> Option<&'a str> {
    request.headers().iter().find_map(|header| {
        if header.field.equiv(name) {
            Some(header.value.as_str().as_ref())
        } else {
            None
        }
    })
}

fn split_url(url: &str) -> (&str, &str) {
    url.split_once('?')
        .map(|(path, query)| (path, query))
        .unwrap_or((url, ""))
}

fn session_parts(path: &str) -> Option<(&str, &str, bool)> {
    let rest = path.strip_prefix("/s/")?;
    match rest.split_once('/') {
        Some((token, after)) => Some((token, after, true)),
        None => Some((rest, "", false)),
    }
}

fn method_is_safe(method: &str) -> bool {
    method == "GET" || method == "HEAD"
}

fn host_is_allowed(host: &str, port: u16) -> bool {
    let host = host.trim();
    if host.is_empty() || host.contains('@') || host.contains('/') || host.contains('\\') {
        return false;
    }
    let loopback = format!("127.0.0.1:{port}");
    let local_name = format!("localhost:{port}");
    host.eq_ignore_ascii_case(&loopback) || host.eq_ignore_ascii_case(&local_name)
}

fn origin_is_allowed(origin: Option<&str>, port: u16, safe_method: bool) -> bool {
    let Some(origin) = origin.map(str::trim).filter(|value| !value.is_empty()) else {
        return safe_method;
    };
    if origin.eq_ignore_ascii_case("null") {
        return false;
    }
    let loopback = format!("http://127.0.0.1:{port}");
    let local_name = format!("http://localhost:{port}");
    origin.eq_ignore_ascii_case(&loopback) || origin.eq_ignore_ascii_case(&local_name)
}

fn sec_fetch_site_allowed(value: Option<&str>) -> bool {
    match value.map(str::trim).filter(|value| !value.is_empty()) {
        None => true,
        Some(value) => matches!(
            value.to_ascii_lowercase().as_str(),
            "none" | "same-origin" | "same-site"
        ),
    }
}

fn token_matches(provided: &str, expected: &str) -> bool {
    let provided = provided.as_bytes();
    let expected = expected.as_bytes();
    if provided.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in provided.iter().zip(expected.iter()) {
        diff |= left ^ right;
    }
    diff == 0
}

fn random_token() -> String {
    let bytes: [u8; 32] = rand::rng().random();
    hex_encode(&bytes)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

#[derive(Deserialize)]
struct UnlockBody {
    password: String,
}

#[derive(Deserialize)]
struct RevealBody {
    service: String,
    field: usize,
}

#[derive(Deserialize)]
struct FieldBody {
    attribute: String,
    value: String,
}

#[derive(Deserialize)]
struct SaveBody {
    name: String,
    replacing: Option<String>,
    fields: Vec<FieldBody>,
}

#[derive(Deserialize)]
struct NameBody {
    name: String,
}

#[derive(Deserialize)]
struct PasswordBody {
    password: String,
    confirm: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_address_is_loopback_only() {
        assert_eq!(BIND_IP, Ipv4Addr::LOCALHOST);
        assert_ne!(BIND_IP, Ipv4Addr::UNSPECIFIED);
    }

    #[test]
    fn token_comparison_rejects_prefixes_and_mismatches() {
        assert!(token_matches("abcd", "abcd"));
        assert!(!token_matches("abc", "abcd"));
        assert!(!token_matches("abcde", "abcd"));
        assert!(!token_matches("abce", "abcd"));
        assert!(!token_matches("", "abcd"));
    }

    #[test]
    fn host_header_must_be_this_loopback_port() {
        assert!(host_is_allowed("127.0.0.1:4321", 4321));
        assert!(host_is_allowed("LocalHost:4321", 4321));
        assert!(host_is_allowed(" 127.0.0.1:4321 ", 4321));
        assert!(!host_is_allowed("127.0.0.1:4322", 4321));
        assert!(!host_is_allowed("127.0.0.1", 4321));
        assert!(!host_is_allowed("0.0.0.0:4321", 4321));
        assert!(!host_is_allowed("evil.com", 4321));
        assert!(!host_is_allowed("127.0.0.1.evil.com:4321", 4321));
        assert!(!host_is_allowed("evil.com:4321", 4321));
        assert!(!host_is_allowed("127.0.0.1:4321.evil.com", 4321));
    }

    #[test]
    fn origin_and_fetch_site_block_cross_site_requests() {
        assert!(origin_is_allowed(None, 4321, true));
        assert!(!origin_is_allowed(None, 4321, false));
        assert!(origin_is_allowed(
            Some("http://127.0.0.1:4321"),
            4321,
            false
        ));
        assert!(origin_is_allowed(
            Some("http://localhost:4321"),
            4321,
            false
        ));
        assert!(!origin_is_allowed(Some("http://evil.com"), 4321, false));
        assert!(!origin_is_allowed(Some("http://127.0.0.1:9"), 4321, false));
        assert!(!origin_is_allowed(
            Some("https://127.0.0.1:4321"),
            4321,
            false
        ));
        assert!(!origin_is_allowed(Some("null"), 4321, true));
        assert!(sec_fetch_site_allowed(None));
        assert!(sec_fetch_site_allowed(Some("none")));
        assert!(sec_fetch_site_allowed(Some("same-origin")));
        assert!(sec_fetch_site_allowed(Some("same-site")));
        assert!(!sec_fetch_site_allowed(Some("cross-site")));
    }

    #[test]
    fn page_does_not_load_remote_assets() {
        let html = PAGE_HTML.to_ascii_lowercase();
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
        assert!(html.contains("master password"));
        assert!(html.contains("logout"));
    }

    #[test]
    fn server_rejects_missing_tokens_bad_hosts_and_cross_site_calls() {
        let dir = super::tests_temp_dir();
        let session = Arc::new(Mutex::new(Session::open_at(dir.join("vault.txt"))));
        session
            .lock()
            .unwrap()
            .test_unlock_with_secret("mail", "password", "super-secret-value");
        let running = spawn(Arc::clone(&session)).unwrap();
        assert_eq!(running.bound.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(running.bound.port(), 0);

        let port = running.bound.port();
        let token = running.token.clone();
        let host = format!("127.0.0.1:{port}");
        let origin = format!("http://127.0.0.1:{port}");

        let (status, _) = http(running.bound, "GET", "/", &host, None, None, None);
        assert_eq!(status, 404);

        let (status, _) = http(
            running.bound,
            "GET",
            &format!("/api/status?token={token}"),
            &host,
            None,
            None,
            None,
        );
        assert_eq!(status, 404);

        let (status, body) = http(
            running.bound,
            "GET",
            &format!("/s/{token}/"),
            &host,
            None,
            Some("none"),
            None,
        );
        assert_eq!(status, 200);
        assert!(body.contains("Master password"));
        assert!(body.contains("no-store"));
        assert!(!body.contains("super-secret-value"));

        let (status, _) = http(
            running.bound,
            "GET",
            &format!("/s/{token}/"),
            "evil.com",
            None,
            Some("none"),
            None,
        );
        assert_eq!(status, 403);

        let (status, _) = http(
            running.bound,
            "GET",
            &format!("/s/{token}/"),
            &host,
            Some("http://evil.example"),
            Some("cross-site"),
            None,
        );
        assert_eq!(status, 403);

        let (status, body) = http(
            running.bound,
            "GET",
            &format!("/s/{token}/api/services"),
            &host,
            None,
            Some("same-origin"),
            None,
        );
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("mail"));
        assert!(body.contains("password"));
        assert!(!body.contains("super-secret-value"));

        let (status, body) = http(
            running.bound,
            "POST",
            &format!("/s/{token}/api/reveal"),
            &host,
            Some(&origin),
            Some("same-origin"),
            Some(r#"{"service":"mail","field":0}"#),
        );
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("super-secret-value"));

        let (status, _) = http(
            running.bound,
            "POST",
            &format!("/s/{token}/api/delete"),
            &host,
            None,
            Some("same-origin"),
            Some(r#"{"name":"mail"}"#),
        );
        assert_eq!(status, 403);

        let (status, _) = http(
            running.bound,
            "POST",
            &format!("/s/{token}/api/logout"),
            &host,
            Some(&origin),
            Some("cross-site"),
            Some("{}"),
        );
        assert_eq!(status, 403);

        let (status, body) = http(
            running.bound,
            "POST",
            &format!("/s/{token}/api/logout"),
            &host,
            Some(&origin),
            Some("same-origin"),
            Some("{}"),
        );
        assert_eq!(status, 200, "{body}");

        let (status, _) = http(
            running.bound,
            "GET",
            &format!("/s/{token}/api/services"),
            &host,
            None,
            Some("same-origin"),
            None,
        );
        assert_eq!(status, 401);
    }
}

#[cfg(test)]
pub(crate) fn tests_temp_dir() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut path = std::env::temp_dir();
    path.push(format!("sdrowssap-web-{}-{nanos}-{n}", std::process::id()));
    std::fs::create_dir_all(&path).unwrap();
    path
}

#[cfg(test)]
fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    host: &str,
    origin: Option<&str>,
    fetch_site: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let body = body.unwrap_or("");
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(origin) = origin {
        request.push_str(&format!("Origin: {origin}\r\n"));
    }
    if let Some(fetch_site) = fetch_site {
        request.push_str(&format!("Sec-Fetch-Site: {fetch_site}\r\n"));
    }
    if !body.is_empty() {
        request.push_str("Content-Type: application/json\r\n");
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).unwrap();

    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        match std::io::Read::read(&mut stream, &mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if complete_http(&buf) {
                    break;
                }
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(err) => panic!("reading response: {err}"),
        }
    }

    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, text)
}

#[cfg(test)]
fn complete_http(buf: &[u8]) -> bool {
    let Some(split) = buf.windows(4).position(|window| window == b"\r\n\r\n") else {
        return false;
    };
    let header = std::str::from_utf8(&buf[..split]).unwrap_or("");
    let length = header.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("content-length") {
            value.trim().parse::<usize>().ok()
        } else {
            None
        }
    });
    match length {
        Some(length) => buf.len() >= split + 4 + length,
        None => false,
    }
}
