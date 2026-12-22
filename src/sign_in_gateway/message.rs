//! What goes in and out of the gateway, and the answer of every request it does not complete.

use std::net::IpAddr;

use log::{debug, error};
use reqwest::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderMap, HeaderValue};
use reqwest::{Method, StatusCode};
use thiserror::Error;

use crate::error::LoginFlowError;
use crate::models::debug_redacted;

/// A request an app sent to the product's API. `Debug` never prints what the person or the app
/// sent.
#[derive(Clone)]
pub struct GatewayRequest {
    /// The method the app used.
    pub method: Method,
    /// The path the app requested, without the query string.
    pub path: String,
    /// The raw query string, without `?`. Only the routes that read one receive it.
    pub query: Option<String>,
    /// Every header the app sent: the gateway picks the ones LoginFlow needs.
    pub headers: HeaderMap,
    /// The raw body, at most [`crate::GATEWAY_REQUEST_BODY_LIMIT`] bytes.
    pub body: Vec<u8>,
    /// The person's address, as the product's trusted edge resolved it. Without one, do not call
    /// the gateway: the address of a proxy would put everybody under a single limit.
    pub client_ip: IpAddr,
}

debug_redacted!(GatewayRequest {
    public: [method, path],
    secret: [query, headers, body, client_ip],
});

/// What the product answers to its app: LoginFlow's own answer, or the gateway's when the request
/// was not completed. `Debug` prints the status only.
#[derive(Clone)]
pub struct GatewayReply {
    /// The status to answer.
    pub status: StatusCode,
    /// The headers to answer. CORS is the product's: none of LoginFlow's is here.
    pub headers: HeaderMap,
    /// The body to answer, byte by byte.
    pub body: Vec<u8>,
}

debug_redacted!(GatewayReply {
    public: [status],
    secret: [headers, body],
});

impl GatewayReply {
    /// An OAuth error body (`{"error": code}`) nobody may cache.
    fn error(status: StatusCode, code: &str) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Self {
            status,
            headers,
            body: serde_json::json!({ "error": code })
                .to_string()
                .into_bytes(),
        }
    }
}

/// Why the gateway did not complete a request. The reason is logged and never sent: the app only
/// learns whether its request was wrong or the gateway failed. No variant carries content of the
/// request, nor of LoginFlow's answer beyond its error code.
#[derive(Debug, Error)]
pub(crate) enum GatewayFailure {
    #[error("the route is not forwarded")]
    RouteNotAdmitted,
    #[error("the request body exceeds the limit")]
    RequestTooLarge,
    #[error("the request is malformed: {0}")]
    InvalidRequest(&'static str),
    #[error("client_credentials is not forwarded")]
    GrantNotAdmitted,
    #[cfg(feature = "actix")]
    #[error("the product could not tell the client address")]
    UnknownClientAddress,
    #[error("the gateway's own token could not be obtained ({0})")]
    Token(&'static str),
    #[error("LoginFlow could not be reached: {0}")]
    Unreachable(reqwest::Error),
    #[error("LoginFlow refused the gateway ({status}, {code})")]
    Refused { status: StatusCode, code: String },
    #[error("LoginFlow answered with a redirect ({0})")]
    Redirected(StatusCode),
    #[error("LoginFlow's answer exceeds the limit")]
    ResponseTooLarge,
    #[error("LoginFlow's discovery document is unusable: {0}")]
    InvalidDiscovery(&'static str),
    #[error("the deadline ran out")]
    DeadlineExceeded,
}

impl GatewayFailure {
    /// The status and the OAuth code the app reads. Never `invalid_grant`: an app ends its session
    /// on it.
    fn answer(&self) -> (StatusCode, &'static str) {
        match self {
            Self::RouteNotAdmitted => (StatusCode::NOT_FOUND, "not_found"),
            Self::RequestTooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "request_too_large"),
            Self::InvalidRequest(_) => (StatusCode::BAD_REQUEST, "invalid_request"),
            Self::GrantNotAdmitted => (StatusCode::BAD_REQUEST, "unsupported_grant_type"),
            Self::DeadlineExceeded => (StatusCode::GATEWAY_TIMEOUT, "gateway_timeout"),
            _ => (StatusCode::BAD_GATEWAY, "bad_gateway"),
        }
    }

    /// Log the failure of `route` (a path of the closed table) and build the app's answer.
    pub(crate) fn into_reply(self, route: &str) -> GatewayReply {
        let (status, code) = self.answer();
        if status.is_server_error() {
            error!("Sign-in gateway {route}: {self}");
        } else {
            debug!("Sign-in gateway {route}: {self}");
        }
        GatewayReply::error(status, code)
    }
}

impl From<LoginFlowError> for GatewayFailure {
    /// Failing to obtain the gateway's token. Only the kind is kept: the message may quote the
    /// token endpoint's answer.
    fn from(err: LoginFlowError) -> Self {
        Self::Token(err.kind())
    }
}

impl From<reqwest::Error> for GatewayFailure {
    fn from(err: reqwest::Error) -> Self {
        // The URL carries the app's query string.
        Self::Unreachable(err.without_url())
    }
}
