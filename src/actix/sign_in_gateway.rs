//! The sign-in gateway as routes of the API ([`crate::SignInGateway`]).

use std::net::IpAddr;
use std::sync::Arc;

use actix_web::http::{Method, StatusCode};
use actix_web::web::Payload;
use actix_web::{HttpRequest, HttpResponse};
use reqwest::Method as GatewayMethod;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

use crate::actix::router::PermissionRouter;
use crate::sign_in_gateway::{
    GATEWAY_DISCOVERY_PATH, GATEWAY_REQUEST_BODY_LIMIT, GatewayFailure, GatewayReply,
    GatewayRequest, GatewayRoute, SignInGateway,
};

impl PermissionRouter {
    /// Declare every route of the sign-in gateway, all public: [`GatewayRoute::all`], forwarded to
    /// LoginFlow, and [`GATEWAY_DISCOVERY_PATH`] with the product's addresses.
    ///
    /// `client_ip` returns the address of the person's device as the product's trusted edge states
    /// it, and `None` when it cannot tell: nothing is forwarded then (`502`, logged as an error).
    /// Return `None` rather than the address of a proxy, which would put everybody under a single
    /// rate limit. Never read it from a header any caller may set.
    ///
    /// `OPTIONS` is not declared and no CORS header is ever copied from LoginFlow: both are the
    /// product's CORS middleware's, which must run before the gate.
    ///
    /// ```rust,no_run
    /// use std::net::IpAddr;
    /// use std::sync::Arc;
    ///
    /// use actix_web::HttpRequest;
    /// use loginflow_sdk::actix::PermissionRouter;
    /// use loginflow_sdk::{PermissionManifest, SignInGateway};
    ///
    /// /// The peer itself: right only for an API that no proxy fronts.
    /// fn client_ip(request: &HttpRequest) -> Option<IpAddr> {
    ///     request.peer_addr().map(|peer| peer.ip())
    /// }
    ///
    /// fn routes(manifest: Arc<PermissionManifest>, gateway: SignInGateway) -> PermissionRouter {
    ///     PermissionRouter::new(manifest).sign_in_gateway(gateway, client_ip)
    /// }
    /// ```
    pub fn sign_in_gateway<F>(self, gateway: SignInGateway, client_ip: F) -> Self
    where
        F: Fn(&HttpRequest) -> Option<IpAddr> + Send + Sync + 'static,
    {
        let client_ip = Arc::new(client_ip);
        let router = GatewayRoute::all().iter().fold(self, |router, route| {
            let gateway = gateway.clone();
            let client_ip = client_ip.clone();
            let forward = move |request: HttpRequest, body: Payload| {
                let gateway = gateway.clone();
                let client_ip = client_ip(&request);
                async move { answer(&gateway, route, client_ip, &request, body).await }
            };
            router.public(actix_method(route.method()), route.path(), forward)
        });
        router.public(Method::GET, GATEWAY_DISCOVERY_PATH, move || {
            let gateway = gateway.clone();
            async move { into_response(gateway.discovery().await) }
        })
    }
}

async fn answer(
    gateway: &SignInGateway,
    route: &GatewayRoute,
    client_ip: Option<IpAddr>,
    request: &HttpRequest,
    body: Payload,
) -> HttpResponse {
    let reply = match read_request(route, client_ip, request, body).await {
        Ok(request) => gateway.forward(request).await,
        Err(failure) => failure.into_reply(route.path()),
    };
    into_response(reply)
}

async fn read_request(
    route: &GatewayRoute,
    client_ip: Option<IpAddr>,
    request: &HttpRequest,
    body: Payload,
) -> Result<GatewayRequest, GatewayFailure> {
    let client_ip = client_ip.ok_or(GatewayFailure::UnknownClientAddress)?;
    let body = body
        .to_bytes_limited(GATEWAY_REQUEST_BODY_LIMIT)
        .await
        .map_err(|_| GatewayFailure::RequestTooLarge)?
        .map_err(|_| GatewayFailure::InvalidRequest("the body could not be read"))?;
    let query = request.query_string();
    Ok(GatewayRequest {
        method: route.method().clone(),
        path: route.path().to_string(),
        query: (!query.is_empty()).then(|| query.to_string()),
        headers: read_headers(request),
        body: body.to_vec(),
        client_ip,
    })
}

/// actix and reqwest use different versions of `http`; both accept the same names and values, so
/// nothing is lost in the conversion.
fn read_headers(request: &HttpRequest) -> HeaderMap {
    request
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            let name = HeaderName::from_bytes(name.as_str().as_bytes()).ok()?;
            Some((name, HeaderValue::from_bytes(value.as_bytes()).ok()?))
        })
        .fold(HeaderMap::new(), |mut headers, (name, value)| {
            headers.append(name, value);
            headers
        })
}

fn actix_method(method: &GatewayMethod) -> Method {
    if method == GatewayMethod::GET {
        Method::GET
    } else {
        Method::POST
    }
}

fn into_response(reply: GatewayReply) -> HttpResponse {
    // The same three digits in the other version of `http`.
    let status =
        StatusCode::from_u16(reply.status.as_u16()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = HttpResponse::build(status);
    for (name, value) in &reply.headers {
        response.append_header((name.as_str(), value.as_bytes()));
    }
    response.body(reply.body)
}
