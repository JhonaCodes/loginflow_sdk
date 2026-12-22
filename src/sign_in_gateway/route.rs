//! The closed table of what the gateway forwards.

use reqwest::Method;

/// Where the product serves the discovery document its apps read. It is answered by the gateway
/// itself ([`crate::SignInGateway::discovery`]), not forwarded.
pub const GATEWAY_DISCOVERY_PATH: &str = "/.well-known/openid-configuration";

/// `POST /oauth2/token`, the route whose `grant_type` is checked before forwarding.
pub(super) const TOKEN_PATH: &str = "/oauth2/token";

/// The part of the app's request a route takes. Any other part is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RouteInput {
    /// An `application/x-www-form-urlencoded` body.
    Form,
    /// The query string.
    Query,
    /// Headers only.
    Nothing,
}

/// One route the gateway forwards. LoginFlow serves it at the same method and path.
#[derive(Debug, PartialEq, Eq)]
pub struct GatewayRoute {
    method: Method,
    path: &'static str,
    pub(super) input: RouteInput,
}

/// Everything else is refused. `introspect` and `client_credentials` belong to machine keys,
/// `authorize` and `end-session` to the browser at LoginFlow's own address.
static ROUTES: [GatewayRoute; 10] = [
    GatewayRoute::new(Method::GET, "/oauth2/jwks", RouteInput::Nothing),
    GatewayRoute::new(Method::POST, TOKEN_PATH, RouteInput::Form),
    GatewayRoute::new(Method::GET, "/oauth2/login-options", RouteInput::Query),
    GatewayRoute::new(Method::POST, "/oauth2/revoke", RouteInput::Form),
    GatewayRoute::new(Method::POST, "/oauth2/device-logout", RouteInput::Form),
    GatewayRoute::new(
        Method::POST,
        "/oauth2/logout-everywhere",
        RouteInput::Nothing,
    ),
    GatewayRoute::new(Method::GET, "/oauth2/organizations", RouteInput::Nothing),
    GatewayRoute::new(Method::GET, "/oauth2/userinfo", RouteInput::Nothing),
    GatewayRoute::new(Method::POST, "/oauth2/userinfo", RouteInput::Nothing),
    GatewayRoute::new(
        Method::POST,
        "/oauth2/authorize-challenge",
        RouteInput::Form,
    ),
];

impl GatewayRoute {
    const fn new(method: Method, path: &'static str, input: RouteInput) -> Self {
        Self {
            method,
            path,
            input,
        }
    }

    /// Every route the gateway forwards.
    pub fn all() -> &'static [GatewayRoute] {
        &ROUTES
    }

    /// The route of exactly this method and path, `None` when the gateway does not forward it.
    pub fn find(method: &Method, path: &str) -> Option<&'static GatewayRoute> {
        ROUTES
            .iter()
            .find(|route| route.method == *method && route.path == path)
    }

    /// The route's method.
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// The route's path, the same on the product's API and on LoginFlow.
    pub fn path(&self) -> &'static str {
        self.path
    }
}
