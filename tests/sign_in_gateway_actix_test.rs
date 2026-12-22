//! The sign-in gateway as routes of an actix API (`PermissionRouter::sign_in_gateway`).
//!
//! TEST_CHARTER
//! - Requirement: a product adds the gateway to its route table with one call, behind the same gate
//!   as its other routes, and stays the owner of its CORS and of the client address.
//! - Oracle: the HTTP answer of the API and the requests a fake LoginFlow receives.
//! - Risk edge: the wiring between actix (`http` 0.2) and the gateway (`http` 1), a request
//!   forwarded without a trusted address, a route the table does not list.
//! - Layer: the whole actix service with the permission gate. The real LoginFlow is not exercised.
//! - Counterfactual: refusals assert that LoginFlow received nothing.

#![cfg(feature = "testing")]

mod common;

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use actix_web::dev::{Service, ServiceResponse};
use actix_web::http::{Method, StatusCode};
use actix_web::middleware::DefaultHeaders;
use actix_web::test::{self as actix_test, TestRequest};
use actix_web::{App, HttpRequest, HttpResponse};
use common::{
    API_AUDIENCE, DISCOVERY_PATH, FakeServer, ISSUER, RecordedRequest, Reply, TOKEN_PATH,
    config_for, discovery_document, manifest, token_reply,
};
use loginflow_sdk::actix::{BuiltRouter, PermissionRouter, RouteMapError};
use loginflow_sdk::testing::FakeVerifier;
use loginflow_sdk::{GATEWAY_REQUEST_BODY_LIMIT, GatewayRoute, SignInGateway};
use serde_json::{Value, json};

const FORM: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");
/// What the product's edge sets, and the only header the resolver of these tests believes.
const EDGE_IP: (&str, &str) = ("X-Edge-Ip", "203.0.113.7");
const REFRESH: &str = "grant_type=refresh_token&refresh_token=lfrt_secret&client_id=app";

fn edge_ip(request: &HttpRequest) -> Option<IpAddr> {
    request
        .headers()
        .get(EDGE_IP.0)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

/// A LoginFlow that gives the gateway its token and answers what it forwards with `answer`.
async fn login_flow(
    answer: impl Fn(&RecordedRequest) -> Reply + Send + Sync + 'static,
) -> FakeServer {
    let issued = AtomicUsize::new(0);
    FakeServer::start(move |request| {
        let is_forwarded = request.header("loginflow-gateway-token").is_some();
        if request.path() == TOKEN_PATH && !is_forwarded {
            token_reply(&issued)
        } else {
            answer(request)
        }
    })
    .await
}

fn router_for(server: &FakeServer) -> BuiltRouter {
    let gateway = SignInGateway::new(config_for(server), "gateway-key", "secret").expect("gateway");
    PermissionRouter::new(Arc::new(manifest()))
        .sign_in_gateway(gateway, edge_ip)
        .route(
            Method::GET,
            "/drivers",
            "rutafacil.drivers.list",
            HttpResponse::Ok,
        )
        .build()
        .expect("router")
}

/// Send `request` to an API with the gateway and a middleware that adds a header of its own.
async fn send(server: &FakeServer, request: TestRequest) -> (ServiceResponse, Vec<u8>) {
    let router = router_for(server);
    let verifier = FakeVerifier::new(API_AUDIENCE).expect("verifier");
    let app = actix_test::init_service(
        App::new()
            .wrap(router.gate(Arc::new(verifier)))
            .wrap(DefaultHeaders::new().add(("X-Product", "yes")))
            .configure(|cfg| router.configure(cfg)),
    )
    .await;
    let response = app.call(request.to_request()).await.expect("response");
    let (request, response) = response.into_parts();
    let (response, body) = response.into_parts();
    let body = actix_web::body::to_bytes(body)
        .await
        .expect("body")
        .to_vec();
    (
        ServiceResponse::new(request, response.set_body(()).map_into_boxed_body()),
        body,
    )
}

fn post(path: &str, body: impl Into<actix_web::web::Bytes>) -> TestRequest {
    TestRequest::post()
        .uri(path)
        .insert_header(FORM)
        .insert_header(EDGE_IP)
        .set_payload(body)
}

fn json_of(body: &[u8]) -> Value {
    serde_json::from_slice(body).expect("JSON body")
}

/// The requests LoginFlow received from the app, without the ones for the gateway's own token.
fn forwarded(server: &FakeServer) -> Vec<RecordedRequest> {
    server
        .requests()
        .into_iter()
        .filter(|request| request.header("loginflow-gateway-token").is_some())
        .collect()
}

#[actix_web::test]
async fn forwards_a_sign_in_without_a_token_of_the_api() {
    let server = login_flow(|_| Reply::ok(r#"{"access_token":"at"}"#)).await;

    let request = post(TOKEN_PATH, REFRESH)
        .insert_header(("DPoP", "proof"))
        .insert_header(("X-Forwarded-For", "198.51.100.1"))
        .insert_header(("LoginFlow-Gateway-Token", "forged"))
        .insert_header(("LoginFlow-Gateway-Client-IP", "198.51.100.2"));
    let (response, body) = send(&server, request).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_of(&body), json!({ "access_token": "at" }));
    let sent = forwarded(&server);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].body, REFRESH);
    assert_eq!(sent[0].header("dpop"), Some("proof"));
    assert_eq!(sent[0].header("loginflow-gateway-token"), Some("token-1"));
    assert_eq!(
        sent[0].header("loginflow-gateway-client-ip"),
        Some(EDGE_IP.1)
    );
    assert_eq!(sent[0].header("x-forwarded-for"), None);
}

#[actix_web::test]
async fn serves_every_route_of_the_gateway() {
    let server = login_flow(|_| Reply::ok("{}")).await;
    for route in GatewayRoute::all() {
        let method = Method::from_bytes(route.method().as_str().as_bytes()).expect("method");
        let uri = format!("{}?client_id=app", route.path());
        let request = post(&uri, REFRESH).method(method);

        let (response, _) = send(&server, request).await;

        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        let last = server.last();
        assert_eq!(last.path(), route.path());
        assert_eq!(last.method, route.method().as_str());
    }
    let options = forwarded(&server)
        .into_iter()
        .find(|request| request.path() == "/oauth2/login-options")
        .expect("login options");
    assert_eq!(options.target, "/oauth2/login-options?client_id=app");
}

#[actix_web::test]
async fn forwards_nothing_when_the_product_cannot_tell_the_client_address() {
    let server = login_flow(|_| Reply::ok("{}")).await;
    let request = TestRequest::post()
        .uri(TOKEN_PATH)
        .insert_header(FORM)
        .insert_header(("X-Forwarded-For", "198.51.100.1"))
        .set_payload(REFRESH);

    let (response, body) = send(&server, request).await;

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(json_of(&body), json!({ "error": "bad_gateway" }));
    assert!(server.requests().is_empty());
}

#[actix_web::test]
async fn refuses_a_body_over_the_limit() {
    let server = login_flow(|_| Reply::ok("{}")).await;
    let largest = format!("{REFRESH}&pad=");
    let largest = format!(
        "{largest}{}",
        "a".repeat(GATEWAY_REQUEST_BODY_LIMIT - largest.len())
    );

    let (response, body) = send(&server, post(TOKEN_PATH, format!("{largest}a"))).await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(json_of(&body), json!({ "error": "request_too_large" }));
    assert!(server.requests().is_empty());

    let (response, _) = send(&server, post(TOKEN_PATH, largest)).await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[actix_web::test]
async fn an_unlisted_route_and_the_other_routes_keep_the_gate() {
    let server = login_flow(|_| Reply::ok("{}")).await;
    for request in [
        post("/oauth2/introspect", "token=at"),
        TestRequest::get().uri("/oauth2/authorize?client_id=app"),
        TestRequest::get().uri("/oauth2/end-session"),
        TestRequest::get().uri(TOKEN_PATH),
    ] {
        let (response, _) = send(&server, request.insert_header(EDGE_IP)).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    let (response, _) = send(&server, TestRequest::get().uri("/drivers")).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(server.requests().is_empty());
}

#[actix_web::test]
async fn answers_with_loginflow_status_and_headers_and_none_of_its_cors() {
    let server = login_flow(|_| {
        Reply::status(400, r#"{"error":"use_dpop_nonce"}"#)
            .with_header("DPoP-Nonce", "nonce-1")
            .with_header("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"")
            .with_header("Retry-After", "7")
            .with_header("Cache-Control", "no-store")
            .with_header("Access-Control-Allow-Origin", "https://loginflow.test")
            .with_header("Access-Control-Allow-Credentials", "true")
            .with_header("Set-Cookie", "lf=1")
    })
    .await;

    let (response, body) = send(&server, post(TOKEN_PATH, REFRESH)).await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body, br#"{"error":"use_dpop_nonce"}"#);
    let mut headers: Vec<(String, &str)> = response
        .headers()
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_str().expect("text")))
        .collect();
    headers.sort();
    assert_eq!(
        headers,
        [
            ("cache-control".into(), "no-store"),
            ("content-type".into(), "application/json"),
            ("dpop-nonce".into(), "nonce-1"),
            ("retry-after".into(), "7"),
            ("www-authenticate".into(), "DPoP error=\"use_dpop_nonce\""),
            ("x-product".into(), "yes"),
        ]
    );
}

#[actix_web::test]
async fn serves_the_discovery_document_of_the_product() {
    let server = FakeServer::start(|_| Reply::ok(discovery_document(ISSUER))).await;

    // No client address: the document is the same for everybody and nothing is forwarded.
    let (response, body) = send(&server, TestRequest::get().uri(DISCOVERY_PATH)).await;

    assert_eq!(response.status(), StatusCode::OK);
    let document = json_of(&body);
    assert_eq!(document["issuer"], ISSUER);
    assert_eq!(
        document["token_endpoint"],
        format!("{API_AUDIENCE}{TOKEN_PATH}")
    );
}

#[actix_web::test]
async fn refuses_a_route_of_the_gateway_declared_twice() {
    let server = login_flow(|_| Reply::ok("{}")).await;
    let gateway =
        SignInGateway::new(config_for(&server), "gateway-key", "secret").expect("gateway");
    let twice = PermissionRouter::new(Arc::new(manifest()))
        .sign_in_gateway(gateway, edge_ip)
        .public(Method::POST, TOKEN_PATH, HttpResponse::Ok)
        .build();
    assert!(matches!(twice, Err(RouteMapError::DuplicateRoute { .. })));
}
