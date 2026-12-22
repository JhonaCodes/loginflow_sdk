# 15. Sign-in gateway

With `SignInGateway` a product's apps sign in at the product's own address
(`https://api.your-product.example/oauth2/...`) and the product's API forwards each request to
LoginFlow. Without it, the apps call LoginFlow directly. Both work at the same time: an app
already published keeps calling LoginFlow.

It is not an open proxy. It forwards a closed table of routes, always to the LoginFlow of the
configuration, with a closed list of headers.

```mermaid
sequenceDiagram
    participant App
    participant API as Product API (SignInGateway)
    participant LF as LoginFlow
    App->>API: POST /oauth2/token + DPoP proof (htu = the API's address)
    API->>API: Admitted route? Client address known?
    API->>LF: Same request + LoginFlow-Gateway-Token + LoginFlow-Gateway-Client-IP
    alt LoginFlow answers about the sign-in
        LF-->>API: Status, body, DPoP-Nonce...
        API-->>App: The same answer
    else 401 gateway_unauthenticated
        API->>LF: New machine token, the request once more
        LF-->>API: Answer
        API-->>App: The answer, or 502 bad_gateway
    end
```

## Requirements

1. **A LoginFlow server with the sign-in gateway** (0.29 or later). An older server ignores the
   two gateway headers and refuses the apps' proofs, because their `htu` is not its own address.
2. **The API's audience is its public address**: `https://api.your-product.example`, without a
   path. LoginFlow expects each proof's `htu` to be the audience followed by the same path. The
   audience is also the `aud` of the access tokens, so changing it on a live product is a
   migration of its own. LoginFlow would admit an audience with a path; `SignInGateway` refuses it
   because it declares its routes at the root of the host.
3. **A machine key bound to that API** that holds `loginflow.signInGateway.forward`
   (`SIGN_IN_GATEWAY_FORWARD_SCOPE`). Prefer a key of its own over the one that manages users or
   organizations: this key can state the address of any client, and a separate key can be revoked
   without stopping the rest.
4. **A trusted way to know the client's address** ([below](#the-clients-address)).
5. **Apps that read their endpoints from the product**
   ([below](#what-changes-in-the-apps)).

## Actix

```rust,ignore
use loginflow_sdk::actix::PermissionRouter;
use loginflow_sdk::{LoginFlowConfig, SignInGateway};

let gateway = SignInGateway::new(LoginFlowConfig::from_env()?, gateway_client_id, gateway_secret)?;

let router = PermissionRouter::new(Arc::new(manifest))
    .sign_in_gateway(gateway, client_ip)   // Fn(&HttpRequest) -> Option<IpAddr>
    .route(Method::GET, "/v1/drivers", "rutafacil.drivers.list", list_drivers)
    .build()?;

App::new()
    .wrap(router.gate(verifier.clone()))
    .wrap(cors())                          // runs before the gate: it answers the preflights
    .configure(|cfg| router.configure(cfg))
```

`sign_in_gateway` declares every route of the next table as public: a person who is signing in has
no access token for the product yet. The routes that do take a token (`userinfo`, `organizations`,
`logout-everywhere`) are authenticated by LoginFlow.

Register the router at the root of the host. Under a prefix, the proof's `htu` would not match.

## What is forwarded

| Method | Path |
|---|---|
| `POST` | `/oauth2/authorize-challenge` |
| `POST` | `/oauth2/token` (every grant but `client_credentials`) |
| `POST` | `/oauth2/revoke` |
| `POST` | `/oauth2/device-logout` |
| `POST` | `/oauth2/logout-everywhere` |
| `GET`, `POST` | `/oauth2/userinfo` |
| `GET` | `/oauth2/organizations` |
| `GET` | `/oauth2/login-options` |
| `GET` | `/oauth2/jwks` |

`GET /.well-known/openid-configuration` is answered by the gateway ([below](#discovery)).

Not forwarded:

- `grant_type=client_credentials` and `/oauth2/introspect`: they are for machines. Forwarded, they
  would let anybody guess machine secrets from the product's address. A backend calls LoginFlow
  directly.
- `/oauth2/authorize` and `/oauth2/end-session`: browser pages, which need LoginFlow's own address
  and cookies.
- `/v1/...`: registering a passkey, TOTP enrollment, changing a password or an email and approving
  a sign-in on another device keep calling LoginFlow directly.

**Headers sent to LoginFlow:** `DPoP`, `Authorization`, `Origin`, `User-Agent`, `Content-Type` and
`Accept` of the app, plus `LoginFlow-Gateway-Token` and `LoginFlow-Gateway-Client-IP` of the
gateway. Anything else is dropped: cookies, `X-Forwarded-For`, and any `LoginFlow-Gateway-*`
header the app may send.

**Headers returned to the app:** `Content-Type`, `Cache-Control`, `DPoP-Nonce`, `WWW-Authenticate`
and `Retry-After`.

## The client's address

LoginFlow limits attempts per address and records it in the security events. The gateway states
that address, so a wrong one has consequences:

- The address of a proxy puts everybody under a single limit: one attacker, or one busy hour,
  blocks the sign-in of the whole product.
- An address read from a header anybody can set lets an attacker change it on every attempt and
  escape the limit.

The SDK therefore never guesses it. `client_ip` returns `Some(address)` only when the product's
trusted edge vouched for it, and `None` otherwise. With `None` nothing is forwarded: the app
receives `502` and the reason is logged as an error.

```rust,ignore
/// `VouchedClientIp` is set by the product's edge middleware, only for a request that proved it
/// came through the proxy (a secret header, mTLS, a private network).
fn client_ip(request: &HttpRequest) -> Option<IpAddr> {
    request.extensions().get::<VouchedClientIp>().map(|vouched| vouched.0)
}
```

`request.peer_addr()` is right only when no proxy fronts the API. Do not use
`ConnectionInfo::realip_remote_addr()`: it believes `X-Forwarded-For` from anybody.

## What the app receives

| Case | Answer |
|---|---|
| LoginFlow answered about the sign-in, success or error | Its status and body, untouched |
| A route or method outside the table (calling `forward` directly) | `404 not_found` |
| A body over 16 KiB (`GATEWAY_REQUEST_BODY_LIMIT`) | `413 request_too_large` |
| A body that is not a UTF-8 form, or `grant_type` absent or repeated | `400 invalid_request` |
| `grant_type=client_credentials` | `400 unsupported_grant_type` |
| The deadline ran out | `504 gateway_timeout` |
| LoginFlow refused the gateway, is unreachable, redirected or answered too much; the client's address is unknown | `502 bad_gateway` |

The gateway's own answers are `{"error": "<code>"}` with `Cache-Control: no-store`. None is
`invalid_grant`, the code on which an app ends its session.

LoginFlow's refusals of the gateway itself (`invalid_gateway_request`, `gateway_unauthenticated`,
`gateway_forbidden`) never reach the app. They are logged at `error` with their code:

| Logged | What to check |
|---|---|
| The gateway's own token could not be obtained | The client id and secret, and that the key holds `loginflow.signInGateway.forward` |
| `gateway_unauthenticated` | The key was disabled or revoked: a new token was refused too |
| `gateway_forbidden` | The API's audience in LoginFlow is not its public URL, or the request names a client, session or token of another application |
| `invalid_gateway_request` | Something between the API and LoginFlow removes or repeats the gateway's headers |

`429` and `503` with `temporarily_unavailable` do reach the app, with their `Retry-After`: the
sign-in can be tried again later.

With Actix, a route outside the table is answered by the gate instead: `403 permission_unmapped`.

## Retries and limits

A request is sent again in one case, once: LoginFlow answered `401 gateway_unauthenticated`. It
answers that before reading the request, so no code, refresh token or proof was spent. The machine
token is renewed first. A timeout or any other error is never retried: LoginFlow may have consumed
a single-use code or rotated the refresh token.

The app must not repeat a `POST` blindly after a `502` or a `504` either. Reusing a refresh token
that was already rotated ends the session.

| Limit | Default | Change it with |
|---|---|---|
| Total time, token and retry included | 25 s | `with_deadline` |
| Request body | 16 KiB | - |
| Response body | 1 MiB | `with_response_limit` |

Keep the deadline below the app's own timeout. Redirects are never followed.
`LoginFlowConfig::timeout_secs` and `user_agent` do not apply to the gateway.

**Add a rate limit per client address in the product, before the gateway.** LoginFlow limits each
address behind a gateway (60 requests a minute by default), and also everything one application
forwards (1200 a minute by default). It counts the second one first, so without a limit in the
product a single address can use up the budget of everybody. Set it above LoginFlow's limit per
address, because a school, an office or a mobile carrier shares one address, and well below the
limit per application. Answer `429` with `Retry-After`.

## CORS

A browser app needs CORS at the product's address, and it is the product's middleware that grants
it. The gateway never copies LoginFlow's `Access-Control-*` headers and declares no `OPTIONS`
route. The middleware must:

- run before the gate, to answer the preflights;
- allow the exact origins of the product's web apps (also registered in the OAuth client's allowed
  origins: LoginFlow still checks `Origin`);
- allow the request headers `DPoP`, `Authorization` and `Content-Type`;
- expose `DPoP-Nonce`, `WWW-Authenticate` and `Retry-After`.

## Discovery

`GET /.well-known/openid-configuration` at the product's address answers LoginFlow's document with
the forwarded endpoints rewritten:

- `issuer` stays LoginFlow's: it is the `iss` of the tokens, which the apps and the product's API
  verify.
- `token_endpoint`, `jwks_uri` and every other endpoint of the table point to the product.
- `authorization_endpoint`, `end_session_endpoint`, `introspection_endpoint` and any other URL
  keep pointing to LoginFlow.

A copy is kept for 10 minutes and served while LoginFlow does not answer. A document of another
`issuer` is refused.

`jwks_uri` pointing to the product means the app trusts the product for the keys that sign its ID
tokens. The product's API must keep reading the keys from LoginFlow: do not point
`LOGINFLOW_URL` or `LOGINFLOW_JWKS_URL` to itself.

## What changes in the apps

The document's address is not `<issuer>/.well-known/openid-configuration`, where OIDC Discovery
expects it. The app needs a separate setting for that address, and must keep comparing the
document's `issuer` with the configured issuer. The rest follows from the document: the app calls
the endpoints it lists and signs each proof for the address it calls.

An app without that setting keeps calling LoginFlow directly, and keeps working.

Nothing else moves: the relying party of the passkeys, the OAuth client, its redirect URIs and the
browser sign-in are the same. After a browser sign-in only the code exchange goes through the
product.

DPoP nonces are per address: an app keeps the product's apart from LoginFlow's. The product's API
must not send a `DPoP-Nonce` of its own on `/oauth2`.

## Secrets in transit

The product's API sees passwords, codes and tokens while it forwards them. The gateway does not
keep or log them: `Debug` of `GatewayRequest` and `GatewayReply` omits query, headers and body,
and the log lines carry only the route, the status and an error code. The product must do its
part:

- no request or response bodies in the access log, nor the headers `Authorization`, `DPoP` and
  `LoginFlow-Gateway-Token`, nor the query string;
- the same for error reporting, tracing and any proxy in front that records payloads;
- TLS end to end, and no response cache on `/oauth2`.

## Deployment order

1. LoginFlow, with the sign-in gateway.
2. The machine key and its permission.
3. The product's API. Verify `GET /.well-known/openid-configuration` and one full sign-in.
4. The apps, with the new address.

An app published before the API cannot sign in. To go back, publish the app without the setting:
the direct route never stops working.

The product becomes part of the path of every sign-in. All its requests reach LoginFlow from the
product's outbound addresses: a per-address rule in a firewall or CDN in front of LoginFlow must
exempt them, because it sees the product and not the person.

## Without Actix

`forward` takes and returns plain data and works with any framework
(`default-features = false`):

```rust,ignore
let reply = gateway
    .forward(GatewayRequest {
        method,            // reqwest::Method
        path,              // "/oauth2/token"
        query,             // Option<String>, without the "?"
        headers,           // every header of the app: the gateway picks
        body,              // Vec<u8>: cap it at GATEWAY_REQUEST_BODY_LIMIT while reading
        client_ip,         // IpAddr
    })
    .await;                // GatewayReply { status, headers, body }
```

Mount one public route per entry of `GatewayRoute::all()`, plus `GATEWAY_DISCOVERY_PATH` answered
with `gateway.discovery().await`.
