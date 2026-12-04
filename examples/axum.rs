//! An axum resource server that takes DPoP-bound access tokens, and a
//! client that calls it.
//!
//! ```text
//! cargo run --example axum --features tower
//! ```
//!
//! The server protects `/items` with `DpopLayer` and asks for server nonces
//! (RFC 9449 section 9); `/health` stays public. The client, through
//! `ProtectedResourceAuth`, gets `401 use_dpop_nonce` first and retries with
//! the nonce. Then a thief replays the token with its own key, and the token
//! is sent as `Bearer`: both are refused. Each response is printed.

use std::collections::HashMap;
use std::error::Error;
use std::sync::{Arc, Mutex};

use axum::http::request::Parts;
use axum::routing::get;
use axum::{Extension, Router};
use oauth_dpop::tower::{Authenticated, DpopLayer, TokenError, TokenValidator, ValidToken};
use oauth_dpop::verifier::{HmacNonces, Verifier};
use oauth_dpop::{DpopKey, ProtectedResourceAuth};

/// The access tokens the server takes, with the user and the key each is
/// bound to. A real resource server validates a JWT access token
/// (signature, `iss`, `aud`, `exp`) and reads its `cnf.jkt`, or asks the
/// authorization server with token introspection (RFC 7662), as
/// `tests/keycloak.rs` does with Keycloak.
#[derive(Default)]
struct Tokens(Mutex<HashMap<String, (String, String)>>);

impl Tokens {
    /// Stands in for the authorization server issuing a token bound to
    /// `jkt` (RFC 9449 section 6).
    fn issue(&self, user: &str, jkt: String) -> String {
        let token = format!("token-{}", self.0.lock().unwrap().len() + 1);
        self.0
            .lock()
            .unwrap()
            .insert(token.clone(), (user.to_owned(), jkt));
        token
    }
}

impl TokenValidator for Tokens {
    /// The user, which handlers read from `Extension<Authenticated<String>>`.
    type Principal = String;

    async fn validate(
        &self,
        access_token: &str,
        _: &Parts,
    ) -> Result<ValidToken<String>, TokenError> {
        match self.0.lock().unwrap().get(access_token) {
            Some((user, jkt)) => Ok(ValidToken::bound(user.clone(), jkt.clone())),
            None => Err(TokenError::Invalid),
        }
    }
}

async fn items(Extension(auth): Extension<Authenticated<String>>) -> String {
    format!("items of {}\n", auth.principal())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    // The URL clients use. Behind a reverse proxy this is the public one,
    // such as https://api.example.com.
    let base = format!("http://{}", listener.local_addr()?);

    let tokens = Arc::new(Tokens::default());
    let verifier = Verifier::new().with_nonce_policy(HmacNonces::generate()?);
    let layer = DpopLayer::new(verifier, tokens.clone(), &base)?;
    // `layer` covers the routes added before it, so `/health` stays public.
    let app = Router::new()
        .route("/items", get(items))
        .layer(layer)
        .route("/health", get(|| async { "ok\n" }));
    tokio::spawn(async move { axum::serve(listener, app).await });

    let http = reqwest::Client::new();
    let url = format!("{base}/items");
    let alice = ProtectedResourceAuth::new(DpopKey::generate()?);
    let token = tokens.issue("alice", alice.key().jkt());

    println!("alice, with her key:");
    call(&http, &alice, &url, &token).await?;

    println!("a thief with alice's token and another key:");
    let thief = ProtectedResourceAuth::new(DpopKey::generate()?);
    call(&http, &thief, &url, &token).await?;

    println!("alice's token as Bearer:");
    let response = http.get(&url).bearer_auth(&token).send().await?;
    print_response(response).await?;

    println!("the public route:");
    print_response(http.get(format!("{base}/health")).send().await?).await?;
    Ok(())
}

/// A GET through `ProtectedResourceAuth`, sent again once if the server
/// asks for a nonce.
async fn call(
    http: &reqwest::Client,
    auth: &ProtectedResourceAuth,
    url: &str,
    access_token: &str,
) -> Result<(), Box<dyn Error>> {
    loop {
        let headers = auth.headers("GET", url, access_token)?;
        let response = http
            .get(url)
            .header("Authorization", headers.authorization)
            .header("DPoP", headers.dpop)
            .send()
            .await?;
        let status = response.status().as_u16();
        let www_authenticate: Vec<String> = response
            .headers()
            .get_all("WWW-Authenticate")
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect();
        let nonce = response
            .headers()
            .get("DPoP-Nonce")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let retry = auth.observe_response(url, status, &www_authenticate, nonce.as_deref());
        print_response(response).await?;
        if !retry {
            return Ok(());
        }
        println!("  (retrying with the nonce)");
    }
}

async fn print_response(response: reqwest::Response) -> Result<(), Box<dyn Error>> {
    println!("  {}", response.status());
    for name in ["WWW-Authenticate", "DPoP-Nonce"] {
        if let Some(value) = response.headers().get(name) {
            println!("  {name}: {}", value.to_str()?);
        }
    }
    let body = response.text().await?;
    if !body.is_empty() {
        print!("  {body}");
    }
    Ok(())
}
