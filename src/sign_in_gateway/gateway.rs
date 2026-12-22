//! Forwarding one request.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{
    ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, ORIGIN,
    RETRY_AFTER, USER_AGENT, WWW_AUTHENTICATE,
};
use reqwest::{Client, StatusCode, Url, redirect, retry};
use tokio::time::timeout;

use super::discovery::DiscoveryCache;
use super::message::{GatewayFailure, GatewayReply, GatewayRequest};
use super::route::{GatewayRoute, RouteInput, TOKEN_PATH};
use crate::config::{ConfigError, LoginFlowConfig};
use crate::error::{LoginFlowError, LoginFlowResult};
use crate::http::read_capped;
use crate::models::SIGN_IN_GATEWAY_FORWARD_SCOPE;
use crate::oauth2::{ClientCredentialsClient, ClientSecret};

/// Longest a forwarded request may take in total: obtaining the gateway's token, sending, and the
/// single retry. Below the 30 s an app usually waits, so the app gets an answer.
pub const DEFAULT_GATEWAY_DEADLINE: Duration = Duration::from_secs(25);

/// Largest request body forwarded, the limit LoginFlow has on `/oauth2`.
pub const GATEWAY_REQUEST_BODY_LIMIT: usize = 16 * 1024;

/// Largest answer of LoginFlow passed on to the app.
pub const DEFAULT_GATEWAY_RESPONSE_LIMIT: usize = 1024 * 1024;

static DPOP: HeaderName = HeaderName::from_static("dpop");
static DPOP_NONCE: HeaderName = HeaderName::from_static("dpop-nonce");
static GATEWAY_TOKEN: HeaderName = HeaderName::from_static("loginflow-gateway-token");
static GATEWAY_CLIENT_IP: HeaderName = HeaderName::from_static("loginflow-gateway-client-ip");

/// The code of LoginFlow's refusal of the gateway's token.
const GATEWAY_UNAUTHENTICATED: &str = "gateway_unauthenticated";

/// Forwards the sign-in of a product's apps to LoginFlow. Build one and clone it: the clones share
/// the connections, the machine token and the discovery copy.
///
/// ```rust,no_run
/// use loginflow_sdk::{
///     GatewayReply, GatewayRequest, LoginFlowConfig, LoginFlowResult, SignInGateway,
/// };
///
/// fn build(client_id: String, client_secret: String) -> LoginFlowResult<SignInGateway> {
///     SignInGateway::new(LoginFlowConfig::from_env()?, client_id, client_secret)
/// }
///
/// async fn answer(gateway: &SignInGateway, request: GatewayRequest) -> GatewayReply {
///     gateway.forward(request).await
/// }
/// ```
#[derive(Clone)]
pub struct SignInGateway {
    pub(super) shared: Arc<Shared>,
    pub(super) deadline: Duration,
    response_limit: usize,
}

pub(super) struct Shared {
    pub(super) http: Client,
    tokens: ClientCredentialsClient,
    /// LoginFlow, from the configuration only.
    base_url: Url,
    pub(super) issuer: String,
    /// This API's audience without a trailing `/`: the address the apps sign their proofs for.
    pub(super) audience: String,
    pub(super) discovery: DiscoveryCache,
}

impl SignInGateway {
    /// Build the gateway of the API `config` describes, with a machine key that holds
    /// [`SIGN_IN_GATEWAY_FORWARD_SCOPE`]. Nothing is requested until the first use.
    ///
    /// `config.api_audience` must be the public address of the API: LoginFlow expects the apps'
    /// DPoP proofs to be signed for it. `config.timeout_secs` and `config.user_agent` do not apply
    /// here: the time is [`SignInGateway::with_deadline`]'s and the user agent is the app's.
    ///
    /// # Errors
    /// [`LoginFlowError::Config`] when the audience is not an `https` origin (`http` is accepted
    /// on a loopback address), when the LoginFlow address is not `https` either, or when both are
    /// the same (the gateway would call itself).
    pub fn new(
        config: LoginFlowConfig,
        client_id: impl Into<String>,
        client_secret: impl Into<ClientSecret>,
    ) -> LoginFlowResult<Self> {
        config.validate()?;
        let base_url = parse_address("base_url", &config.base_url)?;
        let audience = parse_address("api_audience", &config.api_audience)?;
        if audience.path() != "/" {
            return Err(invalid("api_audience", "must not have a path"));
        }
        let issuer_origin = Url::parse(&config.issuer).ok().map(|url| url.origin());
        if audience.origin() == base_url.origin() || Some(audience.origin()) == issuer_origin {
            return Err(invalid(
                "api_audience",
                "must be the product's own address, not LoginFlow's",
            ));
        }

        let http = Client::builder()
            .redirect(redirect::Policy::none())
            .retry(retry::never())
            .build()
            .map_err(|err| {
                LoginFlowError::Config(format!("Failed to create HTTP client: {err}"))
            })?;
        let token_url = address_of(&base_url, TOKEN_PATH);
        let tokens =
            ClientCredentialsClient::new(http.clone(), token_url, client_id, client_secret)
                .with_scope(SIGN_IN_GATEWAY_FORWARD_SCOPE);
        Ok(Self {
            shared: Arc::new(Shared {
                http,
                tokens,
                base_url,
                issuer: config.issuer,
                audience: config.api_audience.trim_end_matches('/').to_string(),
                discovery: DiscoveryCache::default(),
            }),
            deadline: DEFAULT_GATEWAY_DEADLINE,
            response_limit: DEFAULT_GATEWAY_RESPONSE_LIMIT,
        })
    }

    /// Override the total time a request may take (default [`DEFAULT_GATEWAY_DEADLINE`]).
    pub fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    /// Override the largest answer passed on (default [`DEFAULT_GATEWAY_RESPONSE_LIMIT`]).
    pub fn with_response_limit(mut self, limit: usize) -> Self {
        self.response_limit = limit;
        self
    }

    /// Forward `request` and return what to answer the app. It always returns an answer:
    ///
    /// - LoginFlow's own, status and body untouched, with only `Content-Type`, `Cache-Control`,
    ///   `DPoP-Nonce`, `WWW-Authenticate` and `Retry-After`;
    /// - `404`, `413` or `400` when the request is not one the gateway forwards (nothing reaches
    ///   LoginFlow);
    /// - `504 gateway_timeout` past the deadline, and a generic `502 bad_gateway` for any other
    ///   failure, including LoginFlow refusing the gateway. The reason is only logged.
    ///
    /// A request is sent again in one case, once: LoginFlow answered `401 gateway_unauthenticated`,
    /// which it does before reading the request, so no code, refresh token or proof was spent.
    pub async fn forward(&self, request: GatewayRequest) -> GatewayReply {
        let Some(route) = GatewayRoute::find(&request.method, &request.path) else {
            return GatewayFailure::RouteNotAdmitted.into_reply("(unlisted route)");
        };
        if let Err(failure) = check_input(route, &request) {
            return failure.into_reply(route.path());
        }
        timeout(self.deadline, self.exchange(route, &request))
            .await
            .unwrap_or(Err(GatewayFailure::DeadlineExceeded))
            .unwrap_or_else(|failure| failure.into_reply(route.path()))
    }

    async fn exchange(
        &self,
        route: &GatewayRoute,
        request: &GatewayRequest,
    ) -> Result<GatewayReply, GatewayFailure> {
        let tokens = &self.shared.tokens;
        let token = tokens.access_token().await?;
        match self.send(route, request, &token).await {
            Err(GatewayFailure::Refused { status, code })
                if status == StatusCode::UNAUTHORIZED && code == GATEWAY_UNAUTHENTICATED =>
            {
                tokens.invalidate_if_current(&token).await;
                let renewed = tokens.access_token().await?;
                self.send(route, request, &renewed).await
            }
            outcome => outcome,
        }
    }

    async fn send(
        &self,
        route: &GatewayRoute,
        request: &GatewayRequest,
        token: &str,
    ) -> Result<GatewayReply, GatewayFailure> {
        let mut url = self.upstream(route.path());
        if route.input == RouteInput::Query {
            url.set_query(request.query.as_deref());
        }
        let mut outgoing = self
            .shared
            .http
            .request(route.method().clone(), url)
            .headers(forwarded_headers(request, token)?);
        if route.input == RouteInput::Form {
            outgoing = outgoing.body(request.body.clone());
        }

        let response = outgoing.send().await?;
        let status = response.status();
        if status.is_redirection() {
            return Err(GatewayFailure::Redirected(status));
        }
        let headers = pick_headers(
            response.headers(),
            [
                &CONTENT_TYPE,
                &CACHE_CONTROL,
                &DPOP_NONCE,
                &WWW_AUTHENTICATE,
                &RETRY_AFTER,
            ],
        );
        let body = read_capped(response, self.response_limit).await?;
        if body.exceeded {
            return Err(GatewayFailure::ResponseTooLarge);
        }
        if let Some(code) = find_gateway_refusal(status, &body.bytes) {
            return Err(GatewayFailure::Refused { status, code });
        }
        Ok(GatewayReply {
            status,
            headers,
            body: body.bytes,
        })
    }

    /// LoginFlow's address of `path`.
    pub(super) fn upstream(&self, path: &str) -> Url {
        address_of(&self.shared.base_url, path)
    }
}

impl fmt::Debug for SignInGateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignInGateway")
            .field("base_url", &self.shared.base_url.as_str())
            .field("audience", &self.shared.audience)
            .field("deadline", &self.deadline)
            .field("response_limit", &self.response_limit)
            .finish_non_exhaustive()
    }
}

fn invalid(field: &str, reason: &str) -> LoginFlowError {
    ConfigError::InvalidValue(format!("{field} {reason}")).into()
}

/// A bare address: `https`, or `http` on a loopback host, without credentials, query or fragment.
fn parse_address(field: &str, value: &str) -> LoginFlowResult<Url> {
    let url = Url::parse(value).map_err(|_| invalid(field, "is not a URL"))?;
    let is_loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if url.scheme() != "https" && !(url.scheme() == "http" && is_loopback) {
        return Err(invalid(field, "must use https"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid(field, "must not carry credentials"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(invalid(field, "must not have a query or a fragment"));
    }
    Ok(url)
}

/// `path` under `base`, keeping the path prefix `base` may have.
fn address_of(base: &Url, path: &str) -> Url {
    let mut url = base.clone();
    url.set_path(&format!("{}{path}", base.path().trim_end_matches('/')));
    url
}

/// Refuse what LoginFlow should never receive from an app.
fn check_input(route: &GatewayRoute, request: &GatewayRequest) -> Result<(), GatewayFailure> {
    if request.body.len() > GATEWAY_REQUEST_BODY_LIMIT {
        return Err(GatewayFailure::RequestTooLarge);
    }
    if route.input == RouteInput::Form && !is_utf8_form(&request.headers) {
        return Err(GatewayFailure::InvalidRequest(
            "the body must be a UTF-8 form",
        ));
    }
    if route.path() == TOKEN_PATH {
        check_grant(&request.body)?;
    }
    Ok(())
}

/// Whether the body is declared, once, as a form in UTF-8. LoginFlow decodes it with the declared
/// charset: another one would let `grant_type` read differently there than here.
fn is_utf8_form(headers: &HeaderMap) -> bool {
    let mut declared = headers.get_all(CONTENT_TYPE).iter();
    let (Some(content_type), None) = (declared.next(), declared.next()) else {
        return false;
    };
    let Ok(content_type) = content_type.to_str() else {
        return false;
    };
    let mut parts = content_type.split(';').map(str::trim);
    let is_form = parts
        .next()
        .is_some_and(|kind| kind.eq_ignore_ascii_case("application/x-www-form-urlencoded"));
    is_form
        && parts
            .filter_map(|parameter| parameter.split_once('='))
            .filter(|(name, _)| name.trim().eq_ignore_ascii_case("charset"))
            .all(|(_, charset)| {
                charset
                    .trim()
                    .trim_matches('"')
                    .eq_ignore_ascii_case("utf-8")
            })
}

/// A person's grant, stated once. `client_credentials` is a machine's: forwarded, it would let
/// anybody guess machine secrets from the product's address.
fn check_grant(body: &[u8]) -> Result<(), GatewayFailure> {
    let mut grants = form_urlencoded::parse(body)
        .filter(|(name, _)| name == "grant_type")
        .map(|(_, grant)| grant);
    match (grants.next(), grants.next()) {
        (Some(grant), None) if grant == "client_credentials" => {
            Err(GatewayFailure::GrantNotAdmitted)
        }
        (Some(_), None) => Ok(()),
        _ => Err(GatewayFailure::InvalidRequest(
            "grant_type must be stated exactly once",
        )),
    }
}

/// The app's headers LoginFlow needs, plus the gateway's identity and the person's address.
fn forwarded_headers(request: &GatewayRequest, token: &str) -> Result<HeaderMap, GatewayFailure> {
    let mut headers = pick_headers(
        &request.headers,
        [
            &DPOP,
            &AUTHORIZATION,
            &ORIGIN,
            &USER_AGENT,
            &CONTENT_TYPE,
            &ACCEPT,
        ],
    );
    let mut token =
        HeaderValue::from_str(token).map_err(|_| GatewayFailure::Token("InvalidToken"))?;
    token.set_sensitive(true);
    headers.insert(&GATEWAY_TOKEN, token);
    // An IPv4 client seen through an IPv6 socket is the same person: one address, one limit.
    let client_ip = HeaderValue::from_str(&request.client_ip.to_canonical().to_string())
        .map_err(|_| GatewayFailure::InvalidRequest("the client address is not a header value"))?;
    headers.insert(&GATEWAY_CLIENT_IP, client_ip);
    Ok(headers)
}

/// Every value of the `names` present in `headers`, and nothing else.
fn pick_headers<const N: usize>(headers: &HeaderMap, names: [&HeaderName; N]) -> HeaderMap {
    let mut kept = HeaderMap::new();
    for name in names {
        for value in headers.get_all(name) {
            kept.append(name.clone(), value.clone());
        }
    }
    kept
}

/// The code of an answer about the gateway itself, which is not the app's business.
fn find_gateway_refusal(status: StatusCode, body: &[u8]) -> Option<String> {
    if !status.is_client_error() {
        return None;
    }
    let (code, _) = LoginFlowError::extract_error_fields(&String::from_utf8_lossy(body));
    code.filter(|code| code == "invalid_gateway_request" || code.starts_with("gateway_"))
}
