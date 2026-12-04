//! `DpopHttpClient` against a scripted fake authorization server, through
//! the real `oauth2` request builders.

#![cfg(feature = "oauth2")]

mod support;

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Mutex;

use oauth_dpop::DpopKey;
use oauth_dpop::oauth2::{DpopHttpClient, is_dpop_bound};
use oauth2::basic::{BasicClient, BasicTokenType};
use oauth2::http::{Response, StatusCode};
use oauth2::{
    AsyncHttpClient, AuthUrl, AuthorizationCode, ClientId, HttpRequest, HttpResponse, RefreshToken,
    RequestTokenError, SyncHttpClient, TokenResponse, TokenUrl,
};
use support::verify_es256;

const TOKEN_URL: &str = "https://server.example.com/token";
/// RFC 9449 figure 6, with `token_type` as the server sends it.
const TOKEN_RESPONSE: &str = r#"{
    "access_token": "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU",
    "token_type": "DPoP",
    "expires_in": 2677,
    "refresh_token": "Q..Zkm29lexi8VnWg2zPW1x-tgGad0Ibc3s3EwM_Ni4-g"
}"#;
/// RFC 9449 figure 20.
const USE_DPOP_NONCE: &str = r#"{
    "error": "use_dpop_nonce",
    "error_description": "Authorization server requires nonce in DPoP proof"
}"#;

/// Answers each request with the next scripted response and records what it
/// received.
#[derive(Default)]
struct FakeServer {
    responses: Mutex<VecDeque<HttpResponse>>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl FakeServer {
    fn new(responses: Vec<HttpResponse>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: Mutex::default(),
        }
    }

    fn respond(&self, request: HttpRequest) -> Result<HttpResponse, io::Error> {
        self.requests.lock().unwrap().push(request);
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| io::Error::other("no scripted response left"))
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl<'c> AsyncHttpClient<'c> for FakeServer {
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, io::Error>> + Send + Sync + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        let response = self.respond(request);
        Box::pin(async move { response })
    }
}

impl SyncHttpClient for FakeServer {
    type Error = io::Error;

    fn call(&self, request: HttpRequest) -> Result<HttpResponse, io::Error> {
        self.respond(request)
    }
}

fn response(status: u16, body: &str, nonce: Option<&str>) -> HttpResponse {
    let mut builder = Response::builder()
        .status(StatusCode::from_u16(status).unwrap())
        .header("content-type", "application/json");
    if let Some(nonce) = nonce {
        builder = builder.header("DPoP-Nonce", nonce);
    }
    builder.body(body.as_bytes().to_vec()).unwrap()
}

fn oauth_client() -> BasicClient<
    oauth2::EndpointSet,
    oauth2::EndpointNotSet,
    oauth2::EndpointNotSet,
    oauth2::EndpointNotSet,
    oauth2::EndpointSet,
> {
    BasicClient::new(ClientId::new("s6BhdRkqt".to_owned()))
        .set_auth_uri(AuthUrl::new("https://server.example.com/authorize".to_owned()).unwrap())
        .set_token_uri(TokenUrl::new(TOKEN_URL.to_owned()).unwrap())
}

/// The verified claims of the proof in a recorded request.
fn proof_claims(request: &HttpRequest) -> serde_json::Value {
    let mut values = request.headers().get_all("DPoP").iter();
    let proof = values.next().expect("a DPoP header").to_str().unwrap();
    assert!(values.next().is_none(), "one DPoP header");
    verify_es256(proof).expect("a valid proof").claims
}

#[tokio::test]
async fn token_request_carries_a_proof() {
    let server = FakeServer::new(vec![response(200, TOKEN_RESPONSE, None)]);
    let key = DpopKey::generate().unwrap();
    let http = DpopHttpClient::new(server, key);

    let token = oauth_client()
        .exchange_code(AuthorizationCode::new("SplxlOBeZQQYbYS6WxSbIA".to_owned()))
        .request_async(&http)
        .await
        .unwrap();

    // RFC 9449 section 5: a token_type of DPoP; oauth2 lowercases it.
    assert_eq!(
        token.token_type(),
        &BasicTokenType::Extension("dpop".to_owned())
    );
    assert!(is_dpop_bound(&token));

    let requests = http.inner().requests();
    assert_eq!(requests.len(), 1);
    let claims = proof_claims(&requests[0]);
    assert_eq!(claims["htm"], "POST");
    assert_eq!(claims["htu"], TOKEN_URL);
    assert!(claims.get("ath").is_none());
    assert!(claims.get("nonce").is_none());
}

#[tokio::test]
async fn use_dpop_nonce_is_retried_once_with_the_nonce() {
    // RFC 9449 section 8, figures 20 and 21.
    let server = FakeServer::new(vec![
        response(400, USE_DPOP_NONCE, Some("eyJ7S_zG.eyJH0-Z.HX4w-7v")),
        response(200, TOKEN_RESPONSE, None),
    ]);
    let http = DpopHttpClient::new(server, DpopKey::generate().unwrap());

    let token = oauth_client()
        .exchange_refresh_token(&RefreshToken::new(
            "Q..Zkm29lexi8VnWg2zPW1x-tgGad0Ibc3s3EwM_Ni4-g".to_owned(),
        ))
        .request_async(&http)
        .await
        .unwrap();
    assert!(is_dpop_bound(&token));

    let requests = http.inner().requests();
    assert_eq!(requests.len(), 2);
    let first = proof_claims(&requests[0]);
    let second = proof_claims(&requests[1]);
    assert!(first.get("nonce").is_none());
    assert_eq!(second["nonce"], "eyJ7S_zG.eyJH0-Z.HX4w-7v");
    // RFC 9449 section 7.3: a unique proof for the retry.
    assert_ne!(first["jti"], second["jti"]);
    assert_eq!(requests[0].body(), requests[1].body());
    assert_eq!(requests[0].uri(), requests[1].uri());
}

#[tokio::test]
async fn a_second_use_dpop_nonce_is_not_retried() {
    let server = FakeServer::new(vec![
        response(400, USE_DPOP_NONCE, Some("nonce-1")),
        response(400, USE_DPOP_NONCE, Some("nonce-2")),
    ]);
    let http = DpopHttpClient::new(server, DpopKey::generate().unwrap());

    let error = oauth_client()
        .exchange_code(AuthorizationCode::new("code".to_owned()))
        .request_async(&http)
        .await
        .unwrap_err();
    match error {
        RequestTokenError::ServerResponse(response) => {
            assert_eq!(response.error().as_ref(), "use_dpop_nonce");
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert_eq!(http.inner().requests().len(), 2);
}

#[tokio::test]
async fn use_dpop_nonce_without_a_nonce_is_not_retried() {
    let server = FakeServer::new(vec![response(400, USE_DPOP_NONCE, None)]);
    let http = DpopHttpClient::new(server, DpopKey::generate().unwrap());

    let result = oauth_client()
        .exchange_code(AuthorizationCode::new("code".to_owned()))
        .request_async(&http)
        .await;
    assert!(matches!(result, Err(RequestTokenError::ServerResponse(_))));
    assert_eq!(http.inner().requests().len(), 1);
}

#[tokio::test]
async fn several_dpop_nonce_headers_are_ignored() {
    // RFC 9449 section 8: "there MUST NOT be more than one DPoP-Nonce
    // header".
    let mut twice = response(400, USE_DPOP_NONCE, Some("nonce-1"));
    twice
        .headers_mut()
        .append("DPoP-Nonce", "nonce-2".parse().unwrap());
    let server = FakeServer::new(vec![twice]);
    let http = DpopHttpClient::new(server, DpopKey::generate().unwrap());

    let result = oauth_client()
        .exchange_code(AuthorizationCode::new("code".to_owned()))
        .request_async(&http)
        .await;
    assert!(matches!(result, Err(RequestTokenError::ServerResponse(_))));
    assert_eq!(http.inner().requests().len(), 1);
}

#[tokio::test]
async fn nonce_from_a_success_is_used_next_time_at_that_server_only() {
    // RFC 9449 section 8.2, figure 23.
    let server = FakeServer::new(vec![
        response(200, TOKEN_RESPONSE, Some("eyJ7S_zG.eyJbYu3.xQmBj-1")),
        response(200, TOKEN_RESPONSE, None),
        response(200, TOKEN_RESPONSE, None),
    ]);
    let http = DpopHttpClient::new(server, DpopKey::generate().unwrap());
    let refresh = RefreshToken::new("refresh".to_owned());

    for client in [
        oauth_client(),
        oauth_client(),
        // RFC 9449 section 9: another server does not get the nonce.
        oauth_client()
            .set_token_uri(TokenUrl::new("https://other.example.com/token".to_owned()).unwrap()),
    ] {
        client
            .exchange_refresh_token(&refresh)
            .request_async(&http)
            .await
            .unwrap();
    }

    let requests = http.inner().requests();
    assert!(proof_claims(&requests[0]).get("nonce").is_none());
    assert_eq!(
        proof_claims(&requests[1])["nonce"],
        "eyJ7S_zG.eyJbYu3.xQmBj-1"
    );
    assert!(proof_claims(&requests[2]).get("nonce").is_none());
}

#[test]
fn sync_client_retries_too() {
    let server = FakeServer::new(vec![
        response(400, USE_DPOP_NONCE, Some("eyJ7S_zG.eyJH0-Z.HX4w-7v")),
        response(200, TOKEN_RESPONSE, None),
    ]);
    let http = DpopHttpClient::new(server, DpopKey::generate().unwrap());

    let token = oauth_client()
        .exchange_code(AuthorizationCode::new("code".to_owned()))
        .request(&http)
        .unwrap();
    assert!(is_dpop_bound(&token));

    let requests = http.inner().requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        proof_claims(&requests[1])["nonce"],
        "eyJ7S_zG.eyJH0-Z.HX4w-7v"
    );
}

#[tokio::test]
async fn bearer_token_is_not_dpop_bound() {
    let body = TOKEN_RESPONSE.replace("\"DPoP\"", "\"Bearer\"");
    let server = FakeServer::new(vec![response(200, &body, None)]);
    let http = DpopHttpClient::new(server, DpopKey::generate().unwrap());

    let token = oauth_client()
        .exchange_code(AuthorizationCode::new("code".to_owned()))
        .request_async(&http)
        .await
        .unwrap();
    assert!(!is_dpop_bound(&token));
}

#[test]
fn token_request_future_is_send() {
    // Web frameworks need `Send` futures; the plan's bounds keep it.
    fn assert_send<T: Send>(_: T) {}
    let http = DpopHttpClient::new(FakeServer::default(), DpopKey::generate().unwrap());
    let client = oauth_client();
    let code = AuthorizationCode::new("code".to_owned());
    assert_send(client.exchange_code(code).request_async(&http));
}

#[test]
fn works_with_reqwest() {
    // Compiles only if `reqwest::Client` meets the `AsyncHttpClient` bounds.
    fn assert_async_client<C: for<'c> AsyncHttpClient<'c>>(_: &C) {}
    let http = DpopHttpClient::new(oauth2::reqwest::Client::new(), DpopKey::generate().unwrap());
    assert_async_client(&http);
}

/// A custom client in the style of a reqwest-middleware wrapper: its futures
/// are `Send` but not `Sync`.
struct BoxFutureClient(FakeServer);

impl<'c> AsyncHttpClient<'c> for BoxFutureClient {
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, io::Error>> + Send + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        let response = self.0.respond(request);
        Box::pin(async move { response })
    }
}

#[tokio::test]
async fn wraps_a_client_whose_futures_are_only_send() {
    let server = FakeServer::new(vec![response(200, TOKEN_RESPONSE, None)]);
    let http = DpopHttpClient::new(BoxFutureClient(server), DpopKey::generate().unwrap());
    let oauth = oauth_client();
    let request = oauth
        .exchange_code(AuthorizationCode::new("code".to_owned()))
        .request_async(&http);
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&request);
    assert!(is_dpop_bound(&request.await.unwrap()));
    assert_eq!(http.inner().0.requests().len(), 1);
}

#[tokio::test]
async fn wraps_a_closure_that_borrows_local_state() {
    // oauth2 documents `Fn(HttpRequest) -> F` as the way to write a custom
    // client; such a closure may borrow from its surroundings.
    let server = FakeServer::new(vec![response(200, TOKEN_RESPONSE, None)]);
    let closure = |request: HttpRequest| {
        let response = server.respond(request);
        async move { response }
    };
    let http = DpopHttpClient::new(closure, DpopKey::generate().unwrap());
    let token = oauth_client()
        .exchange_code(AuthorizationCode::new("code".to_owned()))
        .request_async(&http)
        .await
        .unwrap();
    assert!(is_dpop_bound(&token));
    assert_eq!(proof_claims(&server.requests()[0])["htm"], "POST");
}
