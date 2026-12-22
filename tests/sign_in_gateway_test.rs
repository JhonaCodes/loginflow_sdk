//! The sign-in gateway (`SignInGateway`): what it forwards to LoginFlow, under whose identity, and
//! what of LoginFlow's answer reaches the app.
//!
//! TEST_CHARTER
//! - Requirement: a product's API forwards the sign-in of its own apps, and nothing else.
//! - Oracle: the requests a fake LoginFlow receives and the reply the app gets; never the internals.
//! - Risk edge: an open proxy, a forged identity, a code or a refresh token spent twice, a secret in
//!   a log line.
//! - Layer: integration over real sockets (`tests/common`). The real LoginFlow is not exercised.
//! - Counterfactual: every refusal asserts that LoginFlow received no request at all, so removing
//!   the check turns the test red.

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use common::{
    API_AUDIENCE, DISCOVERY_PATH, FakeServer, ISSUER, RecordedRequest, Reply, TOKEN_PATH,
    config_for, discovery_document, error_body, token_reply,
};
use log::{LevelFilter, Log, Metadata, Record};
use loginflow_sdk::{
    GATEWAY_REQUEST_BODY_LIMIT, GatewayReply, GatewayRequest, GatewayRoute, LoginFlowConfig,
    SIGN_IN_GATEWAY_FORWARD_SCOPE, SignInGateway,
};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const GATEWAY_TOKEN: &str = "loginflow-gateway-token";
const GATEWAY_CLIENT_IP: &str = "loginflow-gateway-client-ip";
const FORM: &str = "application/x-www-form-urlencoded";
const CLIENT_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
const REFRESH: &str = "grant_type=refresh_token&refresh_token=lfrt_secret&client_id=app";

/// The request the gateway makes for its own token, told apart from a forwarded `POST
/// /oauth2/token` by the gateway headers only the latter carries.
fn is_own_token_request(request: &RecordedRequest) -> bool {
    request.path() == TOKEN_PATH && request.header(GATEWAY_TOKEN).is_none()
}

/// A LoginFlow that issues `token-1`, `token-2`, ... to the gateway and answers what it forwards
/// with `answer`.
async fn login_flow(
    answer: impl Fn(&RecordedRequest) -> Reply + Send + Sync + 'static,
) -> FakeServer {
    let issued = Arc::new(AtomicUsize::new(0));
    FakeServer::start(move |request| {
        if is_own_token_request(request) {
            token_reply(&issued)
        } else {
            answer(request)
        }
    })
    .await
}

fn forwarded(server: &FakeServer) -> Vec<RecordedRequest> {
    server
        .requests()
        .into_iter()
        .filter(|request| !is_own_token_request(request))
        .collect()
}

fn own_token_requests(server: &FakeServer) -> usize {
    server.requests().len() - forwarded(server).len()
}

fn build(config: LoginFlowConfig) -> SignInGateway {
    SignInGateway::new(config, "gateway-key", "gateway-secret").expect("gateway")
}

fn gateway_for(server: &FakeServer) -> SignInGateway {
    build(config_for(server))
}

fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
    pairs
        .iter()
        .map(|(name, value)| {
            (
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            )
        })
        .collect()
}

fn request(method: Method, path: &str) -> GatewayRequest {
    GatewayRequest {
        method,
        path: path.to_string(),
        query: None,
        headers: HeaderMap::new(),
        body: Vec::new(),
        client_ip: CLIENT_IP,
    }
}

fn form(path: &str, body: &str) -> GatewayRequest {
    GatewayRequest {
        headers: headers(&[("content-type", FORM)]),
        body: body.as_bytes().to_vec(),
        ..request(Method::POST, path)
    }
}

fn json_body(reply: &GatewayReply) -> Value {
    serde_json::from_slice(&reply.body).expect("JSON body")
}

fn assert_bad_gateway(reply: &GatewayReply) {
    assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
    assert_eq!(json_body(reply), json!({ "error": "bad_gateway" }));
    assert_eq!(reply.headers["cache-control"], "no-store");
}

// ============================================================================
// What is forwarded
// ============================================================================

#[tokio::test]
async fn forwards_the_request_under_the_gateway_identity_and_drops_forged_headers() {
    let server = login_flow(|_| Reply::ok("{}")).await;
    let mut app_request = form(TOKEN_PATH, REFRESH);
    app_request.headers = headers(&[
        ("dpop", "app-proof"),
        ("authorization", "DPoP app-token"),
        ("origin", "https://app.example.test"),
        ("user-agent", "app/1.0"),
        ("content-type", FORM),
        ("accept", "application/json"),
        ("cookie", "session=1"),
        ("x-forwarded-for", "198.51.100.1"),
        ("forwarded", "for=198.51.100.1"),
        ("loginflow-gateway-token", "forged"),
        ("loginflow-gateway-client-ip", "198.51.100.1"),
        ("loginflow-gateway-anything", "forged"),
    ]);

    let reply = gateway_for(&server).forward(app_request).await;

    assert_eq!(reply.status, StatusCode::OK);
    let received = forwarded(&server);
    assert_eq!(received.len(), 1);
    let received = &received[0];
    assert_eq!(received.body, REFRESH);
    for (name, value) in [
        ("dpop", "app-proof"),
        ("authorization", "DPoP app-token"),
        ("origin", "https://app.example.test"),
        ("user-agent", "app/1.0"),
        ("content-type", FORM),
        ("accept", "application/json"),
        (GATEWAY_TOKEN, "token-1"),
        (GATEWAY_CLIENT_IP, "203.0.113.7"),
    ] {
        let values: Vec<_> = received
            .headers
            .iter()
            .filter(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(values, [value], "{name}");
    }
    for name in [
        "cookie",
        "x-forwarded-for",
        "forwarded",
        "loginflow-gateway-anything",
    ] {
        assert_eq!(received.header(name), None, "{name}");
    }
}

#[tokio::test]
async fn asks_for_its_own_token_for_loginflow_itself_and_reuses_it() {
    let server = login_flow(|_| Reply::ok("{}")).await;
    let gateway = gateway_for(&server);

    gateway.forward(form(TOKEN_PATH, REFRESH)).await;
    gateway
        .forward(form("/oauth2/revoke", "token=lfrt_1"))
        .await;

    assert_eq!(own_token_requests(&server), 1);
    let own: Vec<(String, String)> = form_urlencoded::parse(server.requests()[0].body.as_bytes())
        .into_owned()
        .collect();
    assert!(own.contains(&("grant_type".into(), "client_credentials".into())));
    assert!(own.contains(&("scope".into(), SIGN_IN_GATEWAY_FORWARD_SCOPE.into())));
    // No `resource`: the token's audience is LoginFlow, not an API of the product.
    assert!(own.iter().all(|(name, _)| name != "resource"));
}

#[tokio::test]
async fn states_an_ipv6_address_and_unwraps_an_ipv4_mapped_one() {
    let server = login_flow(|_| Reply::ok("{}")).await;
    let gateway = gateway_for(&server);
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

    for ip in [v6, Ipv4Addr::new(203, 0, 113, 7).to_ipv6_mapped()] {
        gateway
            .forward(GatewayRequest {
                client_ip: IpAddr::V6(ip),
                ..form(TOKEN_PATH, REFRESH)
            })
            .await;
    }

    let stated: Vec<_> = forwarded(&server)
        .iter()
        .map(|r| r.header(GATEWAY_CLIENT_IP).unwrap_or("").to_string())
        .collect();
    assert_eq!(stated, ["2001:db8::1", "203.0.113.7"]);
}

#[tokio::test]
async fn forwards_exactly_the_routes_of_the_contract() {
    let contract = [
        ("GET", "/oauth2/jwks"),
        ("POST", "/oauth2/token"),
        ("GET", "/oauth2/login-options"),
        ("POST", "/oauth2/revoke"),
        ("POST", "/oauth2/device-logout"),
        ("POST", "/oauth2/logout-everywhere"),
        ("GET", "/oauth2/organizations"),
        ("GET", "/oauth2/userinfo"),
        ("POST", "/oauth2/userinfo"),
        ("POST", "/oauth2/authorize-challenge"),
    ];
    let table: Vec<_> = GatewayRoute::all()
        .iter()
        .map(|route| (route.method().as_str(), route.path()))
        .collect();
    assert_eq!(table, contract);

    let server = login_flow(|_| Reply::ok("{}")).await;
    let gateway = gateway_for(&server);
    for (method, path) in contract {
        let mut app_request = form(path, "grant_type=authorization_code");
        app_request.method = method.parse().expect("method");
        app_request.query = Some("client_id=app".into());
        assert_eq!(gateway.forward(app_request).await.status, StatusCode::OK);
        let last = server.last();
        assert_eq!((last.method.as_str(), last.path()), (method, path));
        // Only the part the route reads travels.
        assert_eq!(
            last.target.contains('?'),
            path == "/oauth2/login-options",
            "{path}"
        );
        let takes_form = !last.body.is_empty();
        let expected = matches!(
            path,
            "/oauth2/token"
                | "/oauth2/revoke"
                | "/oauth2/device-logout"
                | "/oauth2/authorize-challenge"
        );
        assert_eq!(takes_form, expected, "{path}");
    }
}

#[tokio::test]
async fn refuses_every_other_route_without_calling_loginflow() {
    let server = login_flow(|_| Reply::ok("{}")).await;
    let gateway = gateway_for(&server);

    for (method, path) in [
        (Method::POST, "/oauth2/introspect"),
        (Method::GET, "/oauth2/authorize"),
        (Method::POST, "/oauth2/authorize"),
        (Method::GET, "/oauth2/end-session"),
        (Method::GET, "/oauth2/token"),
        (Method::OPTIONS, "/oauth2/token"),
        (Method::POST, "/oauth2/token/"),
        (Method::POST, "//oauth2/token"),
        (Method::POST, "/oauth2/%74oken"),
        (Method::POST, "/oauth2/revoke/../introspect"),
        (Method::GET, "/v1/user/passkeys"),
        (Method::GET, "https://elsewhere.test/oauth2/jwks"),
    ] {
        let mut app_request = form(path, REFRESH);
        app_request.method = method.clone();
        let reply = gateway.forward(app_request).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
    }

    assert_eq!(server.requests().len(), 0);
}

#[tokio::test]
async fn refuses_client_credentials_and_forms_loginflow_could_read_differently() {
    let server = login_flow(|_| Reply::ok("{}")).await;
    let gateway = gateway_for(&server);

    for body in [
        "grant_type=client_credentials",
        "grant%5Ftype=client%5Fcredentials&client_id=a&client_secret=b",
        "client_id=a&grant_type=client_credentials",
    ] {
        let reply = gateway.forward(form(TOKEN_PATH, body)).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(
            json_body(&reply),
            json!({ "error": "unsupported_grant_type" })
        );
    }
    for body in [
        "",
        "client_id=a",
        "grant_type=refresh_token&grant_type=client_credentials",
        "grant_type=client_credentials&grant_type=refresh_token",
    ] {
        let reply = gateway.forward(form(TOKEN_PATH, body)).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(json_body(&reply), json!({ "error": "invalid_request" }));
    }
    for content_type in [
        "application/json",
        "application/x-www-form-urlencoded; charset=utf-16",
        "multipart/form-data; boundary=x",
    ] {
        let mut app_request = form(TOKEN_PATH, REFRESH);
        app_request.headers = headers(&[("content-type", content_type)]);
        let reply = gateway.forward(app_request).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{content_type}");
    }
    let mut two_types = form(TOKEN_PATH, REFRESH);
    two_types.headers.append(
        "content-type",
        HeaderValue::from_static("application/x-www-form-urlencoded; charset=utf-16"),
    );
    assert_eq!(
        gateway.forward(two_types).await.status,
        StatusCode::BAD_REQUEST
    );
    let mut untyped = form(TOKEN_PATH, REFRESH);
    untyped.headers.clear();
    assert_eq!(
        gateway.forward(untyped).await.status,
        StatusCode::BAD_REQUEST
    );

    assert_eq!(server.requests().len(), 0);

    let mut utf8 = form(TOKEN_PATH, REFRESH);
    utf8.headers = headers(&[(
        "content-type",
        "application/x-www-form-urlencoded; charset=UTF-8",
    )]);
    assert_eq!(gateway.forward(utf8).await.status, StatusCode::OK);
}

#[tokio::test]
async fn refuses_a_body_over_the_limit_without_calling_loginflow() {
    let server = login_flow(|_| Reply::ok("{}")).await;
    let gateway = gateway_for(&server);
    let prefix = "grant_type=refresh_token&refresh_token=";
    let fits = format!(
        "{prefix}{}",
        "a".repeat(GATEWAY_REQUEST_BODY_LIMIT - prefix.len())
    );

    let reply = gateway.forward(form(TOKEN_PATH, &format!("{fits}a"))).await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(server.requests().len(), 0);

    let reply = gateway.forward(form(TOKEN_PATH, &fits)).await;
    assert_eq!(reply.status, StatusCode::OK);
}

// ============================================================================
// The gateway's own token
// ============================================================================

#[tokio::test]
async fn renews_its_token_and_retries_once_when_loginflow_refuses_it() {
    let server = login_flow(|request| match request.header(GATEWAY_TOKEN) {
        Some("token-1") => Reply::status(401, r#"{"error":"gateway_unauthenticated"}"#),
        _ => Reply::ok(r#"{"access_token":"person"}"#),
    })
    .await;

    let reply = gateway_for(&server)
        .forward(form(TOKEN_PATH, REFRESH))
        .await;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(json_body(&reply), json!({ "access_token": "person" }));
    let received = forwarded(&server);
    assert_eq!(received.len(), 2);
    assert_eq!(received[1].header(GATEWAY_TOKEN), Some("token-2"));
    assert_eq!(received[1].body, REFRESH);
}

#[tokio::test]
async fn gives_up_after_one_retry_and_hides_the_reason() {
    let server = login_flow(|_| {
        Reply::status(
            401,
            error_body("gateway_unauthenticated", "Invalid gateway token"),
        )
        .with_header("WWW-Authenticate", "Gateway")
    })
    .await;

    let reply = gateway_for(&server)
        .forward(form(TOKEN_PATH, REFRESH))
        .await;

    assert_bad_gateway(&reply);
    assert!(!reply.headers.contains_key("www-authenticate"));
    assert_eq!(forwarded(&server).len(), 2);
}

#[tokio::test]
async fn hides_the_other_gateway_errors_without_retrying() {
    for (status, code) in [
        (400, "invalid_gateway_request"),
        (403, "gateway_forbidden"),
        (403, "gateway_added_later"),
        // Only LoginFlow's guard answers 401 with this code; any other status is not its refusal.
        (403, "gateway_unauthenticated"),
    ] {
        let server =
            login_flow(move |_| Reply::status(status, json!({ "error": code }).to_string())).await;
        let reply = gateway_for(&server)
            .forward(form(TOKEN_PATH, REFRESH))
            .await;
        assert_bad_gateway(&reply);
        assert_eq!(forwarded(&server).len(), 1, "{code}");
    }
}

#[tokio::test]
async fn answers_a_generic_failure_when_its_own_token_is_refused() {
    let server = FakeServer::start(|_| {
        Reply::status(
            401,
            r#"{"error":"invalid_client","error_description":"bad secret"}"#,
        )
    })
    .await;

    let reply = gateway_for(&server)
        .forward(form(TOKEN_PATH, REFRESH))
        .await;

    assert_bad_gateway(&reply);
    assert!(forwarded(&server).is_empty());
}

// ============================================================================
// What reaches the app
// ============================================================================

#[tokio::test]
async fn passes_loginflow_answers_on_untouched_with_only_the_admitted_headers() {
    for status in [200, 400, 401, 403, 429, 503] {
        let body = r#"{"error":"use_dpop_nonce", "error_description":"raw  spacing kept"}"#;
        let server = login_flow(move |_| {
            Reply::status(status, body)
                .with_header("DPoP-Nonce", "nonce-1")
                .with_header("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"")
                .with_header("Retry-After", "7")
                .with_header("Cache-Control", "no-store")
                .with_header(
                    "Access-Control-Allow-Origin",
                    "https://loginflow.example.test",
                )
                .with_header("Access-Control-Allow-Credentials", "true")
                .with_header("Set-Cookie", "lf=1")
                .with_header("Location", "https://loginflow.example.test/")
                .with_header("Server", "internal")
        })
        .await;

        let reply = gateway_for(&server)
            .forward(form(TOKEN_PATH, REFRESH))
            .await;

        assert_eq!(reply.status.as_u16(), status);
        assert_eq!(reply.body, body.as_bytes());
        let mut names: Vec<_> = reply.headers.keys().map(|name| name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "cache-control",
                "content-type",
                "dpop-nonce",
                "retry-after",
                "www-authenticate"
            ]
        );
        assert_eq!(reply.headers["dpop-nonce"], "nonce-1");
        assert_eq!(reply.headers["retry-after"], "7");
        assert_eq!(forwarded(&server).len(), 1, "{status} is not retried");
    }
}

#[tokio::test]
async fn never_follows_a_redirect() {
    let elsewhere = FakeServer::start(|_| Reply::ok("{}")).await;
    let location = format!("{}/stolen", elsewhere.base_url);
    let server =
        login_flow(move |_| Reply::status(307, "").with_header("Location", &location)).await;

    let reply = gateway_for(&server)
        .forward(form(TOKEN_PATH, REFRESH))
        .await;

    assert_bad_gateway(&reply);
    assert!(!reply.headers.contains_key("location"));
    assert_eq!(elsewhere.requests().len(), 0);
}

#[tokio::test]
async fn never_follows_a_redirect_with_its_own_credentials() {
    let elsewhere = FakeServer::start(|_| Reply::ok("{}")).await;
    let location = format!("{}/stolen", elsewhere.base_url);
    let server =
        FakeServer::start(move |_| Reply::status(307, "").with_header("Location", &location)).await;

    let reply = gateway_for(&server)
        .forward(form(TOKEN_PATH, REFRESH))
        .await;

    assert_bad_gateway(&reply);
    assert_eq!(elsewhere.requests().len(), 0);
}

#[tokio::test]
async fn refuses_an_answer_over_the_limit() {
    let server = login_flow(|request| {
        let reply = Reply::ok("x".repeat(if request.path() == TOKEN_PATH { 65 } else { 64 }));
        reply.without_content_length()
    })
    .await;
    let gateway = gateway_for(&server).with_response_limit(64);

    assert_bad_gateway(&gateway.forward(form(TOKEN_PATH, REFRESH)).await);
    let fits = gateway.forward(form("/oauth2/revoke", "token=t")).await;
    assert_eq!(fits.status, StatusCode::OK);
}

#[tokio::test]
async fn answers_a_timeout_without_repeating_the_request() {
    let server = login_flow(|_| Reply::ok("{}").delayed(Duration::from_secs(5))).await;
    let gateway = gateway_for(&server).with_deadline(Duration::from_millis(300));

    let reply = gateway.forward(form(TOKEN_PATH, REFRESH)).await;

    assert_eq!(reply.status, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(json_body(&reply), json!({ "error": "gateway_timeout" }));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(forwarded(&server).len(), 1);
}

#[tokio::test]
async fn the_deadline_also_covers_obtaining_the_token() {
    let server = FakeServer::start(|_| Reply::ok("{}").delayed(Duration::from_secs(5))).await;
    let gateway = gateway_for(&server).with_deadline(Duration::from_millis(200));

    let reply = gateway.forward(form(TOKEN_PATH, REFRESH)).await;

    assert_eq!(reply.status, StatusCode::GATEWAY_TIMEOUT);
    assert!(forwarded(&server).is_empty());
}

#[tokio::test]
async fn answers_a_generic_failure_when_loginflow_is_unreachable() {
    let config = LoginFlowConfig {
        base_url: "http://127.0.0.1:1".into(),
        ..config_for(&login_flow(|_| Reply::ok("{}")).await)
    };
    assert_bad_gateway(&build(config).forward(form(TOKEN_PATH, REFRESH)).await);
}

// ============================================================================
// Secrets
// ============================================================================

static LOGGED: Mutex<Vec<String>> = Mutex::new(Vec::new());
struct CapturedLog;

impl Log for CapturedLog {
    fn enabled(&self, _: &Metadata) -> bool {
        true
    }
    fn log(&self, record: &Record) {
        // Only this crate: `hyper` and `reqwest` have their own levels and no bodies.
        if record.target().starts_with("loginflow_sdk") {
            LOGGED
                .lock()
                .expect("log lock")
                .push(record.args().to_string());
        }
    }
    fn flush(&self) {}
}

fn capture_logs() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        log::set_logger(&CapturedLog).expect("logger");
        log::set_max_level(LevelFilter::Trace);
    });
}

#[tokio::test]
async fn no_secret_reaches_debug_or_the_logs() {
    capture_logs();
    let mut app_request = form(TOKEN_PATH, "grant_type=password&password=SECRET-password");
    app_request.query = Some("code=SECRET-query".into());
    app_request
        .headers
        .insert("dpop", HeaderValue::from_static("SECRET-proof"));
    app_request
        .headers
        .insert("authorization", HeaderValue::from_static("SECRET-token"));
    let mut options = request(Method::GET, "/oauth2/login-options");
    options.query = Some("client_id=SECRET-query".into());
    let mut unlisted = app_request.clone();
    unlisted.path = "/SECRET-path".into();

    let mut shown = format!("{app_request:?}");
    for (status, body) in [
        (200, r#"{"access_token":"SECRET-answer"}"#),
        (
            403,
            r#"{"error":"gateway_forbidden","error_description":"SECRET-answer"}"#,
        ),
        (
            401,
            r#"{"error":"gateway_unauthenticated","error_description":"SECRET-answer"}"#,
        ),
        (302, "SECRET-answer"),
    ] {
        let server = login_flow(move |_| Reply::status(status, body)).await;
        let gateway =
            SignInGateway::new(config_for(&server), "key", "SECRET-machine").expect("gateway");
        for sent in [&app_request, &options, &unlisted] {
            shown.push_str(&format!("{:?}", gateway.forward(sent.clone()).await));
        }
        shown.push_str(&format!("{gateway:?}"));
    }
    // The code of a refusal is logged (it says what to fix); the machine secret it is about is not.
    let refusing = FakeServer::start(|_| Reply::status(401, r#"{"error":"invalid_client"}"#)).await;
    SignInGateway::new(config_for(&refusing), "key", "SECRET-machine")
        .expect("gateway")
        .forward(app_request.clone())
        .await;
    let unreachable = LoginFlowConfig {
        base_url: "http://127.0.0.1:1".into(),
        ..config_for(&refusing)
    };
    build(unreachable).forward(options).await;

    assert!(!shown.contains("SECRET"), "{shown}");
    let logged = LOGGED.lock().expect("log lock").join("\n");
    assert!(logged.contains("Sign-in gateway /oauth2/token"), "{logged}");
    assert!(!logged.contains("SECRET"), "{logged}");
}

// ============================================================================
// Construction
// ============================================================================

#[tokio::test]
async fn refuses_a_configuration_that_could_not_work() {
    let server = login_flow(|_| Reply::ok("{}")).await;
    let audiences = [
        "http://api.example.test",
        "https://api.example.test/prefix",
        "https://api.example.test?x=1",
        "https://api.example.test#x",
        "https://user@api.example.test",
        "urn:product:api",
        // The gateway would call itself.
        ISSUER,
        server.base_url.as_str(),
    ];
    for audience in audiences {
        let config = LoginFlowConfig {
            api_audience: audience.to_string(),
            ..config_for(&server)
        };
        assert!(
            SignInGateway::new(config, "key", "secret").is_err(),
            "audience {audience}"
        );
    }
    for base_url in [
        "http://loginflow.example.test",
        "https://user@loginflow.example.test",
        "https://loginflow.example.test?x=1",
        "not a url",
    ] {
        let config = LoginFlowConfig {
            base_url: base_url.to_string(),
            ..config_for(&server)
        };
        assert!(
            SignInGateway::new(config, "key", "secret").is_err(),
            "base URL {base_url}"
        );
    }
}

// ============================================================================
// Discovery
// ============================================================================

/// The document as LoginFlow publishes it, with its first-party extensions.
fn full_document(base_url: &str) -> String {
    let mut document: Value =
        serde_json::from_str(&discovery_document(base_url)).expect("document");
    document["authorization_challenge_endpoint"] =
        json!(format!("{base_url}/oauth2/authorize-challenge"));
    document["loginflow_login_options_endpoint"] =
        json!(format!("{base_url}/oauth2/login-options"));
    document["scopes_supported"] = json!(["openid"]);
    document.to_string()
}

#[tokio::test]
async fn serves_the_discovery_document_with_the_product_addresses() {
    // LoginFlow writes its public address (the issuer) in the document, not the one it is
    // reached at.
    let server = FakeServer::start(|_| Reply::ok(full_document(ISSUER))).await;
    let gateway = gateway_for(&server);

    let reply = gateway.discovery().await;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers["content-type"], "application/json");
    assert_eq!(reply.headers["cache-control"], "public, max-age=3600");
    let theirs = |path: &str| format!("{ISSUER}{path}");
    let ours = |path: &str| format!("{API_AUDIENCE}{path}");
    assert_eq!(
        json_body(&reply),
        json!({
            "issuer": ISSUER,
            "jwks_uri": ours("/oauth2/jwks"),
            "token_endpoint": ours("/oauth2/token"),
            "userinfo_endpoint": ours("/oauth2/userinfo"),
            "revocation_endpoint": ours("/oauth2/revoke"),
            "authorization_challenge_endpoint": ours("/oauth2/authorize-challenge"),
            "loginflow_login_options_endpoint": ours("/oauth2/login-options"),
            "authorization_endpoint": theirs("/oauth2/authorize"),
            "introspection_endpoint": theirs("/oauth2/introspect"),
            "end_session_endpoint": theirs("/oauth2/end-session"),
            "scopes_supported": ["openid"],
        })
    );

    gateway.discovery().await;
    assert_eq!(server.hits(DISCOVERY_PATH), 1, "the document is cached");
}

#[tokio::test]
async fn refuses_a_discovery_document_it_cannot_trust() {
    for body in [
        full_document(ISSUER).replace(
            &format!("\"issuer\":\"{ISSUER}\""),
            "\"issuer\":\"https://other.example.test\"",
        ),
        "not json".to_string(),
        "[]".to_string(),
        " ".repeat(64 * 1024),
    ] {
        let server = FakeServer::start(move |_| Reply::ok(body.clone())).await;
        assert_bad_gateway(&gateway_for(&server).discovery().await);
    }
    let failing = FakeServer::start(|_| Reply::status(503, full_document(ISSUER))).await;
    assert_bad_gateway(&gateway_for(&failing).discovery().await);
}

#[tokio::test]
async fn keeps_serving_the_last_discovery_document_while_loginflow_fails() {
    let server = FakeServer::start(|_| Reply::ok(full_document(ISSUER))).await;
    let gateway = gateway_for(&server);
    let first = gateway.discovery().await;
    server.set_responder(|_| Reply::status(503, "{}"));

    pass_time(Duration::from_secs(601)).await;
    for _ in 0..3 {
        let stale = gateway.discovery().await;
        assert_eq!(stale.status, StatusCode::OK);
        assert_eq!(stale.body, first.body);
    }
    assert_eq!(
        server.hits(DISCOVERY_PATH),
        2,
        "a failed refresh is not repeated on every request"
    );

    pass_time(Duration::from_secs(61)).await;
    gateway.discovery().await;
    assert_eq!(server.hits(DISCOVERY_PATH), 3);
}

async fn pass_time(duration: Duration) {
    tokio::time::pause();
    tokio::time::advance(duration).await;
    tokio::time::resume();
}
