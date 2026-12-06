//! End-to-end tests: the middleware mounted on a real `armature::Application`.
//!
//! `armature-framework` is a dev-dependency on purpose. It re-exports
//! `armature-core`, so these tests only compile when this crate's `Middleware`
//! impl is for the same `armature-core` the framework ships. That is the
//! guard against the 0.7.0 skew (ratelimit on core 0.12, framework on 0.14).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use armature::{Application, Container, Error, HttpRequest, HttpResponse, Router};
use armature_ratelimit::{RateLimitMiddleware, RateLimiter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::task::JoinHandle;

/// A skew between this crate's `armature-core` and the one `armature-framework`
/// ships fails to compile here: `armature::Middleware` is then a different
/// trait from the one `RateLimitMiddleware` implements, so the bound below is
/// unsatisfied. There is nothing to assert at runtime.
#[test]
fn framework_and_ratelimit_share_one_armature_core() {
    fn assert_framework_middleware<M: armature::Middleware + 'static>() {}
    assert_framework_middleware::<RateLimitMiddleware>();
}

async fn ping(_req: HttpRequest) -> Result<HttpResponse, Error> {
    Ok(HttpResponse::new(200))
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    l.local_addr().unwrap().port()
}

/// Send one request from `sock`; returns (status, raw response).
async fn get_with(sock: TcpSocket, port: u16, path: &str, extra_headers: &str) -> (u16, String) {
    let mut stream: TcpStream = sock
        .connect(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .expect("connect to test server");
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{extra_headers}\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf))
        .await
        .expect("response timed out")
        .unwrap_or_else(|e| {
            panic!(
                "reading response failed: {e} (got so far: {:?})",
                String::from_utf8_lossy(&buf)
            )
        });
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no status line in {text:?}"));
    (status, text)
}

fn socket_bound_to(src: &str) -> io::Result<TcpSocket> {
    let sock = TcpSocket::new_v4()?;
    sock.bind(SocketAddr::new(src.parse::<IpAddr>().unwrap(), 0))?;
    Ok(sock)
}

/// Send one request to `/ping` from the given source IP.
async fn get_from(src: &str, port: u16, extra_headers: &str) -> (u16, String) {
    let sock = socket_bound_to(src).unwrap();
    get_with(sock, port, "/ping", extra_headers).await
}

const START_ATTEMPTS: usize = 5;

/// Start a server whose 127.0.0.1 bucket holds `limit` requests, returning its
/// port and task handle.
///
/// `armature::Application` (armature-core 0.14) can only bind through
/// `listen_on(addr)`: it cannot bind port 0 and report the address, and it has
/// no entry point taking a pre-bound listener. So a small race remains between
/// choosing a free port and the server binding it. It is contained, not
/// removed:
/// - `listen_on`'s result is kept; if the task ends during startup its error
///   fails the attempt and startup is retried on a new port (up to
///   `START_ATTEMPTS`, then the last error is panicked with).
/// - readiness is a GET to a route returning a token unique to this attempt,
///   so a foreign listener that grabbed the port is never mistaken for ours.
///
/// Each failed readiness attempt leaks a server thread and its port until the
/// process exits (`abort` cannot stop the blocking thread, see
/// `run_with_bounded_shutdown`). Every extra `serve()` call in this binary adds
/// one such thread, and one more 2 s wait at runtime shutdown.
async fn serve(limit: u64) -> (u16, JoinHandle<Result<(), Error>>) {
    let mut last_err = String::new();
    for attempt in 1..=START_ATTEMPTS {
        match try_serve(limit).await {
            Ok(started) => return started,
            Err(e) => {
                eprintln!("server start attempt {attempt}/{START_ATTEMPTS} failed: {e}");
                last_err = e;
            }
        }
    }
    panic!("server did not start after {START_ATTEMPTS} attempts: {last_err}");
}

async fn try_serve(limit: u64) -> Result<(u16, JoinHandle<Result<(), Error>>), String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let token = format!("armature-ratelimit-test-{}-{nanos}", std::process::id());

    // The readiness probe goes through the middleware and spends one token of
    // the 127.0.0.1 bucket, so the bucket gets one extra.
    let limiter = Arc::new(
        RateLimiter::builder()
            .token_bucket(limit + 1, f64::EPSILON)
            .build()
            .await
            .unwrap(),
    );
    let mut router = Router::new();
    router.get("/ping", ping);
    let body = token.clone().into_bytes();
    router.get("/__token", move |_req: HttpRequest| {
        let body = body.clone();
        async move { Ok::<_, Error>(HttpResponse::new(200).with_body(body)) }
    });
    let app = Application::new(Container::new(), router)
        .use_middleware(RateLimitMiddleware::new(limiter));
    let port = free_port();
    let mut handle = tokio::spawn(async move { app.listen_on(([127, 0, 0, 1], port)).await });

    for _ in 0..100 {
        if handle.is_finished() {
            return Err(match handle.await {
                Ok(Ok(())) => format!("listen_on on port {port} returned without an error"),
                Ok(Err(e)) => format!("listen_on on port {port} failed: {e}"),
                Err(e) => format!("server task on port {port} died: {e}"),
            });
        }
        let connect = TcpStream::connect(("127.0.0.1", port));
        if let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_millis(500), connect).await {
            drop(stream);
            let sock = TcpSocket::new_v4().unwrap();
            let (status, text) = get_with(sock, port, "/__token", "").await;
            if status == 200 && text.ends_with(&token) {
                return Ok((port, handle));
            }
            handle.abort();
            let _ = (&mut handle).await;
            return Err(format!(
                "port {port} answered, but not with this server's token: {text:?}"
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    handle.abort();
    Err(format!("server on port {port} did not become ready in 5s"))
}

fn retry_after_secs(response: &str) -> u64 {
    let value = response
        .lines()
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("retry-after").then_some(value)
        })
        .unwrap_or_else(|| panic!("429 should carry Retry-After: {response}"));
    value
        .trim()
        .parse::<u64>()
        .unwrap_or_else(|e| panic!("Retry-After {value:?} is not an integer ({e}): {response}"))
}

/// Owns the runtime so that it is shut down with a deadline on every exit path,
/// including a panic unwinding out of `block_on`. A plain drop of the runtime
/// would wait without limit for the stuck server thread (see
/// `run_with_bounded_shutdown`), turning a failed assertion into a CI hang.
struct BoundedRuntime(Option<tokio::runtime::Runtime>);

impl Drop for BoundedRuntime {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            // `shutdown_timeout` takes `self`, hence the `Option`.
            rt.shutdown_timeout(Duration::from_secs(2));
        }
    }
}

/// Aborts the server task when dropped, also when a failed assertion unwinds.
struct AbortOnDrop(JoinHandle<Result<(), Error>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Runs `body` on a runtime that is shut down with a 2 s deadline instead of
/// dropped, on success and on panic.
///
/// What is known (armature-core 0.14 with armature-h1 0.7.1):
/// - `Application::listen_on` serves from a `spawn_blocking` thread.
/// - After the server task is aborted, that thread never exits. Every run
///   reaches the 2 s deadline.
/// - `JoinHandle::abort` cannot cancel `spawn_blocking` work, and `Application`
///   has no graceful-stop API and no way to take a pre-bound listener.
/// - Dropping a runtime waits for its blocking pool without limit, so with
///   `#[tokio::test]` the binary hung in about a third of runs on Windows.
///
/// The root cause has not been diagnosed upstream.
/// TODO: link the upstream armature-h1 issue once it is filed.
///
/// `shutdown_timeout` abandons the thread after 2 s; it dies with the test
/// process.
fn run_with_bounded_shutdown(body: impl std::future::Future<Output = ()>) {
    let rt = BoundedRuntime(Some(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap(),
    ));
    rt.0.as_ref().unwrap().block_on(body);
}
#[test]
fn limits_per_socket_peer_and_ignores_x_forwarded_for() {
    run_with_bounded_shutdown(limits_per_socket_peer_and_ignores_x_forwarded_for_body());
}

async fn limits_per_socket_peer_and_ignores_x_forwarded_for_body() {
    const N: u64 = 3;
    let (port, server) = serve(N).await;
    let _server = AbortOnDrop(server);

    // Rotating X-Forwarded-For / X-Real-IP must not mint new buckets.
    for i in 0..N {
        let hdr = format!("X-Forwarded-For: 203.0.113.{i}\r\nX-Real-IP: 203.0.113.{i}\r\n");
        let (status, text) = get_from("127.0.0.1", port, &hdr).await;
        assert_eq!(status, 200, "request {i} should pass: {text}");
    }
    let (status, text) = get_from("127.0.0.1", port, "X-Forwarded-For: 203.0.113.99\r\n").await;
    assert_eq!(status, 429, "request N+1 must be limited: {text}");
    let retry_after = retry_after_secs(&text);
    assert!(
        retry_after > 0,
        "Retry-After must be a positive number of seconds: {text}"
    );

    // A different socket peer has its own bucket. macOS only routes 127.0.0.1
    // on loopback by default, so binding 127.0.0.2 fails there with
    // EADDRNOTAVAIL (`ErrorKind::AddrNotAvailable`); skip that assertion on
    // macOS only. On Linux and Windows a bind failure is a real failure.
    match socket_bound_to("127.0.0.2") {
        Ok(sock) => {
            let (status, text) = get_with(sock, port, "/ping", "").await;
            assert_eq!(status, 200, "other peer must still be allowed: {text}");
        }
        Err(e) if cfg!(target_os = "macos") && e.kind() == io::ErrorKind::AddrNotAvailable => {
            eprintln!("SKIPPED second-peer assertion: cannot bind 127.0.0.2 here ({e})");
        }
        Err(e) => panic!("cannot bind 127.0.0.2 ({:?}): {e}", e.kind()),
    }
}
