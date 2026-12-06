//! End-to-end tests: the middleware mounted on a real `armature::Application`.
//!
//! `armature-framework` is a dev-dependency on purpose. It re-exports
//! `armature-core`, so these tests only compile when this crate's `Middleware`
//! impl is for the same `armature-core` the framework ships. That is the
//! guard against the 0.7.0 skew (ratelimit on core 0.12, framework on 0.14).

use std::any::TypeId;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use armature::{Application, Container, Error, HttpRequest, HttpResponse, Router};
use armature_ratelimit::{RateLimitMiddleware, RateLimiter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

/// The framework's re-exported types must be the very same types this crate
/// builds against. A second `armature-core` in the graph changes the TypeId.
#[test]
fn framework_and_ratelimit_share_one_armature_core() {
    assert_eq!(
        TypeId::of::<armature::HttpRequest>(),
        TypeId::of::<armature_core::HttpRequest>()
    );
    assert_eq!(
        TypeId::of::<armature::HttpResponse>(),
        TypeId::of::<armature_core::HttpResponse>()
    );
    // Compile-time check as well: only accepted if `Middleware` is the same trait.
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

/// Send one request from the given source IP; returns (status, raw response head).
async fn get_from(src: &str, port: u16, extra_headers: &str) -> (u16, String) {
    let sock = TcpSocket::new_v4().unwrap();
    sock.bind(SocketAddr::new(src.parse::<IpAddr>().unwrap(), 0))
        .unwrap();
    let mut stream: TcpStream = sock
        .connect(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();
    let req = format!(
        "GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{extra_headers}\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf))
        .await
        .expect("response timed out")
        .ok();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no status line in {text:?}"));
    (status, text)
}

async fn serve(limit: u64) -> (u16, tokio::task::JoinHandle<()>) {
    let limiter = Arc::new(
        RateLimiter::builder()
            .token_bucket(limit, f64::EPSILON)
            .build()
            .await
            .unwrap(),
    );
    let mut router = Router::new();
    router.get("/ping", ping);
    let app = Application::new(Container::new(), router)
        .use_middleware(RateLimitMiddleware::new(limiter));
    let port = free_port();
    let handle = tokio::spawn(async move {
        let _ = app.listen_on(([127, 0, 0, 1], port)).await;
    });
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return (port, handle);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("server did not start");
}

#[tokio::test]
async fn limits_per_socket_peer_and_ignores_x_forwarded_for() {
    const N: u64 = 3;
    let (port, server) = serve(N).await;

    // Rotating X-Forwarded-For / X-Real-IP must not mint new buckets.
    for i in 0..N {
        let hdr = format!("X-Forwarded-For: 203.0.113.{i}\r\nX-Real-IP: 203.0.113.{i}\r\n");
        let (status, text) = get_from("127.0.0.1", port, &hdr).await;
        assert_eq!(status, 200, "request {i} should pass: {text}");
    }
    let (status, text) = get_from("127.0.0.1", port, "X-Forwarded-For: 203.0.113.99\r\n").await;
    assert_eq!(status, 429, "request N+1 must be limited: {text}");
    assert!(
        text.to_ascii_lowercase().contains("retry-after:"),
        "429 should carry Retry-After: {text}"
    );

    // A different socket peer has its own bucket.
    let (status, text) = get_from("127.0.0.2", port, "").await;
    assert_eq!(status, 200, "other peer must still be allowed: {text}");

    server.abort();
}
