//! A product's API receives the sign-in of its own apps at its own address and forwards it to
//! LoginFlow.
//!
//! [`SignInGateway`] is not an open proxy: it forwards the closed table of [`GatewayRoute::all`],
//! always to the configured LoginFlow, with the headers of a closed list. LoginFlow admits the
//! request because the gateway authenticates itself (`LoginFlow-Gateway-Token`, a
//! `client_credentials` token with [`crate::SIGN_IN_GATEWAY_FORWARD_SCOPE`]) and states whose
//! request it is (`LoginFlow-Gateway-Client-IP`). The app's DPoP proof travels untouched: LoginFlow
//! expects its `htu` to be this API's audience followed by the same path.
//!
//! The person's address is a typed [`std::net::IpAddr`] the product supplies. It is never read
//! from a header here: only the product knows which proxy it may believe.
//!
//! With the `actix` feature, `PermissionRouter::sign_in_gateway` declares every route at once.
//! The integration guide is `docs/15-sign-in-gateway.md`.

mod discovery;
mod gateway;
mod message;
mod route;

pub use gateway::{
    DEFAULT_GATEWAY_DEADLINE, DEFAULT_GATEWAY_RESPONSE_LIMIT, GATEWAY_REQUEST_BODY_LIMIT,
    SignInGateway,
};
#[cfg(feature = "actix")]
pub(crate) use message::GatewayFailure;
pub use message::{GatewayReply, GatewayRequest};
pub use route::{GATEWAY_DISCOVERY_PATH, GatewayRoute};
