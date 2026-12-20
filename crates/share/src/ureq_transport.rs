//! The real [`Transport`]: a small blocking HTTP client (ureq 3, rustls).

use crate::client::{HttpRequest, HttpResponse, Transport, TransportError};
use std::time::Duration;

/// Largest response body read (the server's own request limit for a text secret is 25 MiB).
const MAX_RESPONSE_BYTES: u64 = 32 * 1024 * 1024;

/// How long connecting, sending the request and waiting for the response headers may each take.
const SHORT_TIMEOUT: Duration = Duration::from_secs(15);

/// How long sending or receiving a body may take (room for large payloads on slow links).
const BODY_TIMEOUT: Duration = Duration::from_secs(300);

/// Blocking HTTP transport.
///
/// Defaults, all chosen because the requests carry read tokens:
/// * no redirects are followed (a redirect would carry the token to another host) and 4xx and
///   5xx answers are returned as ordinary responses;
/// * proxy settings in the environment (`HTTPS_PROXY`, `ALL_PROXY`, ...) are **ignored**; use
///   [`UreqTransport::with_proxy`] to opt in to one proxy on purpose;
/// * TLS certificates are checked against the operating system's trust store;
/// * connecting, sending the request and receiving the response headers each time out after 15
///   seconds, and sending or receiving a body after 5 minutes (there is no single overall cap);
/// * responses larger than 32 MiB are an error.
#[derive(Debug, Clone)]
pub struct UreqTransport {
    agent: ureq::Agent,
}

fn base_config(user_agent: &str) -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .user_agent(user_agent)
        .proxy(None)
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                .build(),
        )
        .timeout_resolve(Some(SHORT_TIMEOUT))
        .timeout_connect(Some(SHORT_TIMEOUT))
        .timeout_send_request(Some(SHORT_TIMEOUT))
        .timeout_recv_response(Some(SHORT_TIMEOUT))
        .timeout_send_body(Some(BODY_TIMEOUT))
        .timeout_recv_body(Some(BODY_TIMEOUT))
}

impl UreqTransport {
    /// A transport that identifies itself with `user_agent`; there is no default. The protocol
    /// asks for a name and a contact URL, e.g. `MyApp/1.2 (+https://myapp.example)`.
    pub fn new(user_agent: &str) -> Self {
        Self {
            agent: base_config(user_agent).build().into(),
        }
    }

    /// Like [`UreqTransport::new`] but sends everything through the proxy at `proxy_url`
    /// (`http://host:port`, `https://…` or `socks5://…`). Environment proxy settings stay ignored.
    pub fn with_proxy(user_agent: &str, proxy_url: &str) -> Result<Self, TransportError> {
        let proxy = ureq::Proxy::new(proxy_url).map_err(|e| TransportError(e.to_string()))?;
        Ok(Self {
            agent: base_config(user_agent).proxy(Some(proxy)).build().into(),
        })
    }

    /// The agent's configuration, for tests.
    #[doc(hidden)]
    pub fn config(&self) -> &ureq::config::Config {
        self.agent.config()
    }
}

impl Transport for UreqTransport {
    fn send(&self, request: &HttpRequest<'_>) -> Result<HttpResponse, TransportError> {
        let method = ureq::http::Method::from_bytes(request.method.as_bytes())
            .map_err(|e| TransportError(e.to_string()))?;
        let mut builder = ureq::http::Request::builder()
            .method(method)
            .uri(request.url);
        for (name, value) in request.headers {
            builder = builder.header(*name, *value);
        }
        let http_request = builder
            .body(request.body)
            .map_err(|e| TransportError(e.to_string()))?;

        let mut response = self
            .agent
            .run(http_request)
            .map_err(|e| TransportError(e.to_string()))?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .filter_map(|(name, value)| {
                value
                    .to_str()
                    .ok()
                    .map(|v| (name.as_str().to_owned(), v.to_owned()))
            })
            .collect();
        let body = response
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE_BYTES)
            .read_to_vec()
            .map_err(|e| TransportError(e.to_string()))?;
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}
