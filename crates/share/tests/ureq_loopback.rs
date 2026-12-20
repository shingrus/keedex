//! The real transport against a throwaway server on 127.0.0.1 inside this test process. Nothing
//! leaves the machine.
#![cfg(feature = "ureq")]

use share::{Client, CreateOptions, Error, HttpRequest, Transport, UreqTransport};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

const UA: &str = "TestApp/1.0 (+https://example.test)";

/// Accepts one connection, giving up (so the test fails) after `limit`.
fn accept_within(listener: &TcpListener, limit: Duration) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + limit;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                // sockets accepted from a non-blocking listener may inherit that mode
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                return stream;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "no connection arrived within {limit:?}"
                );
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("accept failed: {e}"),
        }
    }
}

/// Reads one HTTP request (head and Content-Length body) off `stream`.
fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).expect("read request");
        buf.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&buf);
        if let Some(head_end) = text.find("\r\n\r\n") {
            let len = text
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|v| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if buf.len() >= head_end + 4 + len {
                break;
            }
        }
        if n == 0 {
            break;
        }
    }
    buf
}

/// Serves each canned response to one connection and returns the raw requests it saw. Fails
/// (rather than hangs) when a connection does not arrive in time.
fn serve(responses: Vec<String>) -> (u16, thread::JoinHandle<Vec<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let mut seen = Vec::new();
        for response in responses {
            let mut stream = accept_within(&listener, Duration::from_secs(10));
            seen.push(read_request(&mut stream));
            stream.write_all(response.as_bytes()).unwrap();
        }
        seen
    });
    (port, handle)
}

fn http(status: &str, extra: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}",
        body.len()
    )
}

const JSON: &[(&str, &str)] = &[("Content-Type", "application/json")];

#[test]
fn sends_the_request_as_given_and_returns_any_status_without_following_redirects() {
    let (port, server) = serve(vec![
        http("200 OK", "X-Probe: yes\r\n", r#"{"status":"ok"}"#),
        http("429 Too Many Requests", "", r#"{"status":"slow"}"#),
        http(
            "302 Found",
            "Location: http://127.0.0.1:1/elsewhere\r\n",
            "",
        ),
    ]);
    let transport = UreqTransport::new(UA);
    let url = format!("http://127.0.0.1:{port}/api/get?src=testapp");

    let ok = transport
        .send(&HttpRequest::new("POST", &url, JSON, br#"{"id":"x"}"#))
        .unwrap();
    assert_eq!(
        (ok.status, ok.body.as_slice()),
        (200, &br#"{"status":"ok"}"#[..])
    );
    assert_eq!(ok.header("x-probe"), Some("yes"));
    assert_eq!(ok.header("Content-Type"), Some("application/json"));
    let limited = transport
        .send(&HttpRequest::new("POST", &url, JSON, b"{}"))
        .unwrap();
    assert_eq!(limited.status, 429);
    let redirect = transport
        .send(&HttpRequest::new("POST", &url, JSON, b"{}"))
        .unwrap();
    assert_eq!(redirect.status, 302, "redirects must not be followed");
    assert_eq!(
        redirect.header("location"),
        Some("http://127.0.0.1:1/elsewhere")
    );

    let seen = server.join().unwrap();
    let first = String::from_utf8_lossy(&seen[0]).into_owned();
    assert!(
        first.starts_with("POST /api/get?src=testapp HTTP/1.1"),
        "{first}"
    );
    let head = first.to_ascii_lowercase();
    assert!(head.contains("content-type: application/json"));
    assert!(head.contains("user-agent: testapp/1.0 (+https://example.test)"));
    assert!(head.contains("content-length: 10"));
    assert!(first.ends_with(r#"{"id":"x"}"#));
}

#[test]
fn client_end_to_end_over_loopback_and_connection_failure() {
    // The body is not decryptable here; the point is that the real transport carries a save and
    // maps a refusal.
    let (port, server) = serve(vec![http(
        "200 OK",
        "",
        r#"{"status":"error","newId":"0"}"#,
    )]);
    let client = Client::new(
        UreqTransport::new(UA),
        &format!("http://127.0.0.1:{port}"),
        "testapp",
    )
    .unwrap();
    assert_eq!(
        client
            .create_text("s", "", &CreateOptions::default())
            .unwrap_err(),
        Error::Refused
    );
    let seen = server.join().unwrap();
    let first = String::from_utf8_lossy(&seen[0]).to_ascii_lowercase();
    assert!(first.starts_with("post /api/savesecret?src=testapp http/1.1"));
    assert!(first.contains("user-agent: testapp/1.0 (+https://example.test)"));

    // nobody listening: a transport error, not a panic
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let client = Client::new(
        UreqTransport::new(UA),
        &format!("http://127.0.0.1:{closed}"),
        "testapp",
    )
    .unwrap();
    assert!(matches!(
        client.create_text("s", "", &CreateOptions::default()),
        Err(Error::Transport(_))
    ));
}

#[test]
fn the_default_config_is_the_safe_one() {
    let config = UreqTransport::new(UA).config().clone();
    assert!(config.proxy().is_none(), "no proxy unless asked for");
    assert_eq!(config.max_redirects(), 0);
    assert!(!config.http_status_as_error());
    assert!(matches!(
        config.tls_config().root_certs(),
        ureq::tls::RootCerts::PlatformVerifier
    ));
    let t = config.timeouts();
    assert_eq!(t.global, None, "no single cap over the whole exchange");
    for short in [t.connect, t.resolve, t.send_request, t.recv_response] {
        assert_eq!(short, Some(Duration::from_secs(15)));
    }
    for long in [t.send_body, t.recv_body] {
        assert_eq!(long, Some(Duration::from_secs(300)));
    }
}

#[test]
fn an_explicit_proxy_is_used_and_a_bad_one_is_an_error() {
    // The "proxy" is a local server: it accepts the CONNECT, then answers the tunnelled request
    // itself instead of forwarding it.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let proxy = thread::spawn(move || {
        let mut stream = accept_within(&listener, Duration::from_secs(10));
        let connect = String::from_utf8_lossy(&read_request(&mut stream)).into_owned();
        stream
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .unwrap();
        let tunnelled = String::from_utf8_lossy(&read_request(&mut stream)).into_owned();
        stream
            .write_all(http("200 OK", "", r#"{"status":"ok"}"#).as_bytes())
            .unwrap();
        (connect, tunnelled)
    });
    let transport =
        UreqTransport::with_proxy(UA, &format!("http://127.0.0.1:{proxy_port}")).unwrap();
    assert!(transport.config().proxy().is_some());
    let response = transport
        .send(&HttpRequest::new(
            "POST",
            "http://127.0.0.1:9/api/get?src=testapp",
            JSON,
            b"{}",
        ))
        .unwrap();
    assert_eq!(response.status, 200);
    let (connect, tunnelled) = proxy.join().unwrap();
    assert!(
        connect.starts_with("CONNECT 127.0.0.1:9 HTTP/1.1"),
        "{connect}"
    );
    assert!(
        tunnelled.starts_with("POST /api/get?src=testapp HTTP/1.1"),
        "{tunnelled}"
    );

    assert!(UreqTransport::with_proxy(UA, "not a proxy url").is_err());
}

#[test]
fn a_listener_that_never_gets_a_connection_fails_the_test_instead_of_hanging() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let result = std::panic::catch_unwind(|| accept_within(&listener, Duration::from_millis(50)));
    assert!(result.is_err());
}
