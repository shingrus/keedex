//! `UreqTransport` must not pick up proxy settings from the environment: the requests carry read
//! tokens, and `HTTPS_PROXY` / `ALL_PROXY` in the environment are not the user's decision to send
//! them to a proxy. This lives in its own test binary (one test, one process) because it sets
//! environment variables.
#![cfg(feature = "ureq")]

use share::{HttpRequest, Transport, UreqTransport};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn proxy_variables_in_the_environment_are_ignored() {
    let trap = TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let trap_url = format!("http://127.0.0.1:{}", trap.local_addr().unwrap().port());

    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_port = target.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        target.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut stream = loop {
            match target.accept() {
                Ok((s, _)) => break s,
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
                Err(e) => panic!("target never got the request: {e}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    });

    // SAFETY: this test binary has a single test, so no other thread touches the environment
    // while these are set.
    unsafe {
        for name in [
            "ALL_PROXY",
            "all_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
        ] {
            std::env::set_var(name, &trap_url);
        }
        std::env::remove_var("NO_PROXY");
        std::env::remove_var("no_proxy");
    }

    // Control: ureq's own defaults do read these variables.
    assert!(
        ureq::Agent::new_with_defaults().config().proxy().is_some(),
        "the environment variables are not seen by ureq at all, so this test proves nothing"
    );

    let transport = UreqTransport::new("TestApp/1.0");
    assert!(transport.config().proxy().is_none());
    let url = format!("http://127.0.0.1:{target_port}/api/get?src=testapp");
    let response = transport
        .send(&HttpRequest::new(
            "POST",
            &url,
            &[("Content-Type", "application/json")],
            b"{}",
        ))
        .unwrap();
    assert_eq!(response.status, 200);

    let seen = server.join().unwrap();
    assert!(
        seen.starts_with("POST /api/get?src=testapp HTTP/1.1"),
        "{seen}"
    );
    assert!(
        trap.accept().is_err(),
        "the transport connected to the proxy from the environment"
    );
}
