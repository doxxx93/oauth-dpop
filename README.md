# oauth-dpop

OAuth 2.0 Demonstrating Proof of Possession (DPoP, [RFC 9449]) for Rust:
creating and verifying DPoP proofs, a wrapper for the [`oauth2`] crate's
HTTP clients, and a tower layer for resource servers.

DPoP binds an access token to a key pair the client holds. The client signs
a short-lived JWT, the DPoP proof, for each request, and the server takes
the token only together with a proof made by that key, so a leaked token
alone is of no use.

## Status

The client side came in 0.1, the server side in 0.2. Before 1.0 a minor
version (0.x) may change the API; see the [changelog](CHANGELOG.md). The
API documentation is on [docs.rs](https://docs.rs/oauth-dpop).

| Feature | Side | Adds |
| --- | --- | --- |
| (none) | client | `DpopKey`: ES256 keys (generated or PKCS#8 PEM), proofs and the thumbprint for `dpop_jkt`. `ProtectedResourceAuth`: the headers for requests to protected resources, with resource server nonces. |
| `oauth2` | client | `oauth2::DpopHttpClient`: proofs on the `oauth2` crate's token requests, with `use_dpop_nonce` retries. |
| `verifier` | server | `verifier::Verifier`: the checks of RFC 9449 section 4.3 for token endpoints and protected resources, replay detection and server nonces. ES256/384/512, PS256/384/512, RS256/384/512 and Ed25519. |
| `tower` | server | `tower::DpopLayer`: a tower layer for resource servers (axum, tonic, hyper) that answers refused requests as RFC 9449 sections 7 and 9 describe. Implies `verifier`. |

```sh
cargo add oauth-dpop                       # client
cargo add oauth-dpop --features oauth2     # client using the oauth2 crate
cargo add oauth-dpop --features verifier   # authorization server
cargo add oauth-dpop --features tower      # resource server
```

## Client

`ProtectedResourceAuth` holds the key an access token is bound to and works
with any HTTP client: it gives the header values for a request and reads
the response, so it can send the server's nonce next time.

```rust
use oauth_dpop::ProtectedResourceAuth;

/// A GET with a DPoP-bound access token, sent again once if the server
/// asks for a nonce (RFC 9449 section 9). Keep one `ProtectedResourceAuth`
/// per key, so nonces carry over between requests.
async fn get(
    http: &reqwest::Client,
    auth: &ProtectedResourceAuth,
    url: &str,
    access_token: &str,
) -> Result<reqwest::Response, Box<dyn std::error::Error>> {
    let mut retried = false;
    loop {
        let headers = auth.headers("GET", url, access_token)?;
        let response = http
            .get(url)
            .header("Authorization", headers.authorization)
            .header("DPoP", headers.dpop)
            .send()
            .await?;
        let www_authenticate = response
            .headers()
            .get_all("WWW-Authenticate")
            .iter()
            .filter_map(|value| value.to_str().ok());
        let nonce = response
            .headers()
            .get("DPoP-Nonce")
            .and_then(|value| value.to_str().ok());
        let retry =
            auth.observe_response(url, response.status().as_u16(), www_authenticate, nonce);
        if retry && !retried {
            retried = true;
            continue;
        }
        return Ok(response);
    }
}
```

The token comes from the authorization server's token endpoint. With the
`oauth2` feature, `DpopHttpClient::new(http, key)` wraps the `oauth2`
crate's HTTP client, so its token requests carry proofs and retry when the
server asks for a nonce; `is_dpop_bound` tells whether the server bound the
token. The `oauth2` module documentation has a full authorization code
flow, and `examples/bluesky.rs` logs in to Bluesky, whose servers require
DPoP.

## Resource server

`DpopLayer` asks a `TokenValidator` you write whether the access token is
valid and which key it is bound to, checks the proof against that key, and
gives the inner service an `Authenticated` with your principal. Every other
request gets a `401` or `400` with the `WWW-Authenticate` header RFC 9449
describes.

```rust
use axum::http::request::Parts;
use axum::routing::get;
use axum::{Extension, Router};
use oauth_dpop::tower::{Authenticated, DpopLayer, TokenError, TokenValidator, ValidToken};
use oauth_dpop::verifier::{HmacNonces, Verifier};

struct Tokens;

impl TokenValidator for Tokens {
    /// What handlers get: here the token's subject.
    type Principal = String;

    async fn validate(
        &self,
        access_token: &str,
        _request: &Parts,
    ) -> Result<ValidToken<String>, TokenError> {
        let (subject, jkt) = check_access_token(access_token).ok_or(TokenError::Invalid)?;
        Ok(ValidToken::bound(subject, jkt))
    }
}

/// Checks a JWT access token (signature, `iss`, `aud`, `exp`) and returns
/// its subject and `cnf.jkt`, or asks the authorization server with token
/// introspection (RFC 7662).
fn check_access_token(access_token: &str) -> Option<(String, String)> {
    todo!()
}

async fn items(Extension(auth): Extension<Authenticated<String>>) -> String {
    format!("items of {}", auth.principal())
}

async fn serve() -> Result<(), Box<dyn std::error::Error>> {
    // Server nonces are optional (RFC 9449 section 9).
    let verifier = Verifier::new().with_nonce_policy(HmacNonces::generate()?);
    // The URL clients use, which behind a reverse proxy differs from the
    // address the server listens on.
    let layer = DpopLayer::new(verifier, Tokens, "https://api.example.com")?;
    let app = Router::new().route("/items", get(items)).layer(layer);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

`examples/axum.rs` runs a server like this one and calls it through
`ProtectedResourceAuth`.

## Authorization server

At a token endpoint, `Verifier` checks the proof and gives the thumbprint
to bind the new token to. Checking and recording the proof are separate
steps, so the replay store keeps only proofs that came with a valid grant.

```rust
use oauth_dpop::verifier::{Request, Verifier, VerifyError};

/// Checks the proof of a token request (RFC 9449 section 5) and returns
/// the thumbprint for the new token's `cnf.jkt`.
async fn check_token_request(
    verifier: &Verifier,
    token_endpoint: &str,
    dpop_header_values: &[&str],
) -> Result<String, VerifyError> {
    let request = Request::new("POST", token_endpoint, dpop_header_values.iter().copied());
    // On an error, answer 400 with `error.error_code()` in the JSON body,
    // and `DPoP-Nonce: error.nonce()` when there is one.
    let checked = verifier.check(&request).await?;
    // Validate the client and the grant here (a refresh token or an
    // authorization code may already be bound to `checked.jkt()`), then
    // record the proof so that it cannot be used again.
    let verified = verifier.record(checked).await?;
    Ok(verified.jkt().to_owned())
}
```

## Testing

The crate is tested against the examples of RFC 9449, against proofs for
every algorithm from OpenSSL and from panva's `dpop` and `jose` (the
JavaScript libraries most DPoP clients use), against Keycloak 26.4 and
26.8 (`tests/keycloak.rs`: the client side, and `DpopLayer` with tokens
introspected through Keycloak), and against Bluesky (`examples/bluesky.rs`).

## Minimum supported Rust version

Rust 1.88. Raising it is a minor version change.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

[RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449
[`oauth2`]: https://crates.io/crates/oauth2
