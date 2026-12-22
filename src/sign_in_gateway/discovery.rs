//! The discovery document as the product serves it: LoginFlow's, with the address of every
//! forwarded route replaced by the product's.

use std::time::Duration;

use log::warn;
use reqwest::StatusCode;
use reqwest::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde_json::{Map, Value};
use tokio::sync::Mutex;
use tokio::time::{Instant, timeout};

use super::gateway::SignInGateway;
use super::message::{GatewayFailure, GatewayReply};
use super::route::{GATEWAY_DISCOVERY_PATH, GatewayRoute};
use crate::discovery::DISCOVERY_BODY_LIMIT;
use crate::http::read_capped;

/// How long a copy is served before asking LoginFlow again. LoginFlow limits the requests per
/// address, and all of them come from the product's.
const DOCUMENT_TTL: Duration = Duration::from_secs(600);

/// How long the previous copy keeps being served after a refresh failed.
const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(60);

/// Longest a download may take: other requests wait for it.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(5);

/// The last document served. The lock is held while downloading, so concurrent requests share one
/// download.
#[derive(Default)]
pub(super) struct DiscoveryCache(Mutex<Option<CachedDocument>>);

struct CachedDocument {
    reply: GatewayReply,
    refresh_at: Instant,
}

impl SignInGateway {
    /// The answer to `GET /.well-known/openid-configuration` at the product's address: LoginFlow's
    /// document with every forwarded endpoint at this API's audience. The `issuer` stays
    /// LoginFlow's (it is the `iss` of the tokens), and so does every endpoint the gateway does
    /// not forward (`authorization_endpoint`, `end_session_endpoint`, `introspection_endpoint`).
    ///
    /// The document is kept for 10 minutes, and the last good copy keeps being served while
    /// LoginFlow does not answer. Without one the answer is a generic `502` or `504`.
    pub async fn discovery(&self) -> GatewayReply {
        timeout(self.deadline, self.cached_document())
            .await
            .unwrap_or(Err(GatewayFailure::DeadlineExceeded))
            .unwrap_or_else(|failure| failure.into_reply(GATEWAY_DISCOVERY_PATH))
    }

    async fn cached_document(&self) -> Result<GatewayReply, GatewayFailure> {
        let mut cached = self.shared.discovery.0.lock().await;
        if let Some(document) = cached.as_ref()
            && Instant::now() < document.refresh_at
        {
            return Ok(document.reply.clone());
        }
        let downloaded = timeout(DOWNLOAD_TIMEOUT, self.download_document())
            .await
            .unwrap_or(Err(GatewayFailure::DeadlineExceeded));
        match (downloaded, cached.as_mut()) {
            (Ok(reply), _) => {
                *cached = Some(CachedDocument {
                    reply: reply.clone(),
                    refresh_at: Instant::now() + DOCUMENT_TTL,
                });
                Ok(reply)
            }
            (Err(failure), Some(document)) => {
                warn!("Sign-in gateway discovery: {failure}; serving the previous copy");
                document.refresh_at = Instant::now() + RETRY_AFTER_FAILURE;
                Ok(document.reply.clone())
            }
            (Err(failure), None) => Err(failure),
        }
    }

    async fn download_document(&self) -> Result<GatewayReply, GatewayFailure> {
        let response = self
            .shared
            .http
            .get(self.upstream(GATEWAY_DISCOVERY_PATH))
            .send()
            .await?;
        if response.status() != StatusCode::OK {
            return Err(GatewayFailure::InvalidDiscovery("unexpected status"));
        }
        let body = read_capped(response, DISCOVERY_BODY_LIMIT).await?;
        if body.exceeded {
            return Err(GatewayFailure::ResponseTooLarge);
        }
        let mut document: Map<String, Value> = serde_json::from_slice(&body.bytes)
            .map_err(|_| GatewayFailure::InvalidDiscovery("not a JSON object"))?;
        if document.get("issuer").and_then(Value::as_str) != Some(self.shared.issuer.as_str()) {
            return Err(GatewayFailure::InvalidDiscovery("another issuer"));
        }
        for value in document.values_mut() {
            if let Some(address) = value.as_str().and_then(|url| self.product_address(url)) {
                *value = Value::String(address);
            }
        }
        Ok(build_document_reply(document))
    }

    /// The product's address of a LoginFlow `url`, `None` when the gateway does not forward it.
    fn product_address(&self, url: &str) -> Option<String> {
        let issuer = self.shared.issuer.trim_end_matches('/');
        GatewayRoute::all()
            .iter()
            .map(GatewayRoute::path)
            .find(|path| {
                url.strip_suffix(path) == Some(issuer) || url == self.upstream(path).as_str()
            })
            .map(|path| format!("{}{path}", self.shared.audience))
    }
}

fn build_document_reply(document: Map<String, Value>) -> GatewayReply {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    // As LoginFlow publishes it.
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    GatewayReply {
        status: StatusCode::OK,
        headers,
        body: Value::Object(document).to_string().into_bytes(),
    }
}
