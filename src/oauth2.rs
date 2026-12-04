//! DPoP for the [`oauth2`] crate's token requests.
//!
//! [`DpopHttpClient`] wraps any [`oauth2::AsyncHttpClient`] or
//! [`oauth2::SyncHttpClient`] and adds a DPoP proof to every request it
//! sends, so token requests need no other change (RFC 9449 section 5).
//! [`is_dpop_bound`] tells whether the server did bind the token.
//!
//! ```no_run
//! use oauth2::basic::BasicClient;
//! use oauth2::{
//!     AuthUrl, AuthorizationCode, ClientId, CsrfToken, PkceCodeChallenge, RedirectUrl,
//!     TokenUrl,
//! };
//! use oauth_dpop::DpopKey;
//! use oauth_dpop::oauth2::{DpopHttpClient, is_dpop_bound};
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let key = DpopKey::generate()?;
//! let client = BasicClient::new(ClientId::new("client".to_owned()))
//!     .set_auth_uri(AuthUrl::new("https://server.example.com/authorize".to_owned())?)
//!     .set_token_uri(TokenUrl::new("https://server.example.com/token".to_owned())?)
//!     .set_redirect_uri(RedirectUrl::new("https://client.example.com/cb".to_owned())?);
//!
//! // Bind the authorization code to the key with `dpop_jkt`
//! // (RFC 9449 section 10).
//! let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
//! let (auth_url, csrf_state) = client
//!     .authorize_url(CsrfToken::new_random)
//!     .set_pkce_challenge(pkce_challenge)
//!     .add_extra_param("dpop_jkt", key.jkt())
//!     .url();
//!
//! // The user authorizes and the redirect brings back the code.
//! # let code = AuthorizationCode::new("code".to_owned());
//!
//! let http = oauth2::reqwest::Client::builder()
//!     .redirect(oauth2::reqwest::redirect::Policy::none())
//!     .build()?;
//! let http = DpopHttpClient::new(http, key);
//! let token = client
//!     .exchange_code(code)
//!     .set_pkce_verifier(pkce_verifier)
//!     .request_async(&http)
//!     .await?;
//!
//! // RFC 9449 section 5: a `token_type` other than DPoP means the token
//! // is a plain bearer token.
//! if !is_dpop_bound(&token) {
//!     return Err("the server did not bind the token to the key".into());
//! }
//! # Ok(())
//! # }
//! ```

use std::error::Error as StdError;
use std::fmt;
use std::future::Future;
use std::pin::Pin;

use oauth2::http::header::{HeaderMap, HeaderName, HeaderValue};
use oauth2::{AsyncHttpClient, HttpRequest, HttpResponse, SyncHttpClient, TokenResponse};

use crate::nonce::NonceCache;
use crate::{DpopKey, Error};

const DPOP: HeaderName = HeaderName::from_static("dpop");
const DPOP_NONCE: HeaderName = HeaderName::from_static("dpop-nonce");

/// Whether the token response says the access token is bound to the DPoP
/// key: its `token_type` is `DPoP` (RFC 9449 section 5).
///
/// `oauth2` lowercases `token_type` before parsing it, so a `DPoP` token
/// arrives as `BasicTokenType::Extension("dpop")`; the comparison ignores
/// case.
///
/// RFC 9449 section 5: if the type is anything else, "the access token
/// protection provided by DPoP is not given", and the client "MUST discard
/// the response in this case if this protection is deemed important".
pub fn is_dpop_bound<T>(response: &T) -> bool
where
    T: TokenResponse,
    T::TokenType: AsRef<str>,
{
    response.token_type().as_ref().eq_ignore_ascii_case("dpop")
}

/// An `oauth2` HTTP client that adds a DPoP proof to every request.
///
/// It keeps the latest `DPoP-Nonce` of each server, puts it in the next
/// proof for that server (RFC 9449 section 8.2), and when the server
/// answers `400` with `use_dpop_nonce` and a new nonce, sends the request
/// once more with a new proof carrying that nonce (RFC 9449 section 8).
///
/// Nonces are kept per origin (scheme, host and port). Authorization
/// servers that share an origin but issue their own nonces, such as two
/// Keycloak realms on one host, should each get their own `DpopHttpClient`.
///
/// It implements [`SyncHttpClient`] when the wrapped client does, and
/// [`AsyncHttpClient`] when the wrapped client is `Sync` and its futures are
/// `Send`: `reqwest::Client` outside WebAssembly, a custom client returning
/// a boxed `dyn Future + Send`, or a closure. Its own futures are `Send`
/// (not `Sync`, unlike `reqwest::Client`'s), so token requests can run in
/// spawned tasks and web handlers.
///
/// Proofs carry no `ath`, so it is meant for requests to the authorization
/// server, not to protected resources.
pub struct DpopHttpClient<C> {
    inner: C,
    key: DpopKey,
    nonces: NonceCache,
}

impl<C> DpopHttpClient<C> {
    /// Wraps `inner`, signing proofs with `key`.
    pub fn new(inner: C, key: DpopKey) -> Self {
        Self {
            inner,
            key,
            nonces: NonceCache::default(),
        }
    }

    /// The key proofs are signed with.
    pub fn key(&self) -> &DpopKey {
        &self.key
    }

    /// The wrapped HTTP client.
    pub fn inner(&self) -> &C {
        &self.inner
    }

    /// `request` with a new proof in its `DPoP` header.
    fn sign(&self, mut request: HttpRequest, uri: &str) -> Result<HttpRequest, Error> {
        let nonce = self.nonces.get(uri);
        let proof = self
            .key
            .proof(request.method().as_str(), uri, None, nonce.as_deref())?;
        let value = HeaderValue::try_from(proof).expect("a proof is base64url and dots");
        request.headers_mut().insert(DPOP, value);
        Ok(request)
    }

    /// Stores the response's nonce and tells whether to retry with it.
    fn needs_retry(&self, uri: &str, response: &HttpResponse) -> bool {
        self.nonces.observe_token_response(
            uri,
            response.status().as_u16(),
            response.body(),
            dpop_nonce(response.headers()),
        )
    }
}

impl<C: fmt::Debug> fmt::Debug for DpopHttpClient<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpopHttpClient")
            .field("inner", &self.inner)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

/// The single `DPoP-Nonce` header value. RFC 9449 section 8: "there MUST
/// NOT be more than one DPoP-Nonce header", so a response with several is
/// treated as having none.
fn dpop_nonce(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(DPOP_NONCE).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

type InnerFuture<'c, E> = Pin<Box<dyn Future<Output = Result<HttpResponse, E>> + Send + 'c>>;

impl<'c, C> AsyncHttpClient<'c> for DpopHttpClient<C>
where
    C: AsyncHttpClient<'c> + Sync + 'c,
    C::Future: Send,
{
    type Error = DpopHttpClientError<C::Error>;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        // Boxing the inner future keeps its type, which depends on `'c`, out
        // of the async block below. Without that, rustc cannot prove the
        // block `Send` unless `C` implements the trait for every lifetime.
        let inner = &self.inner;
        let send = move |request: HttpRequest| -> InnerFuture<'c, C::Error> {
            Box::pin(inner.call(request))
        };
        Box::pin(async move {
            let uri = request.uri().to_string();
            let first = self.sign(request.clone(), &uri)?;
            let response = send(first).await.map_err(DpopHttpClientError::Http)?;
            if !self.needs_retry(&uri, &response) {
                return Ok(response);
            }
            // RFC 9449 section 8: retry once, with a new proof that carries
            // the nonce.
            let second = self.sign(request, &uri)?;
            let response = send(second).await.map_err(DpopHttpClientError::Http)?;
            self.needs_retry(&uri, &response);
            Ok(response)
        })
    }
}

impl<C: SyncHttpClient> SyncHttpClient for DpopHttpClient<C> {
    type Error = DpopHttpClientError<C::Error>;

    fn call(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        let uri = request.uri().to_string();
        let first = self.sign(request.clone(), &uri)?;
        let response = self.inner.call(first).map_err(DpopHttpClientError::Http)?;
        if !self.needs_retry(&uri, &response) {
            return Ok(response);
        }
        // RFC 9449 section 8: retry once, with a new proof that carries the
        // nonce.
        let second = self.sign(request, &uri)?;
        let response = self.inner.call(second).map_err(DpopHttpClientError::Http)?;
        self.needs_retry(&uri, &response);
        Ok(response)
    }
}

/// An error from [`DpopHttpClient`].
#[derive(Debug)]
#[non_exhaustive]
pub enum DpopHttpClientError<E> {
    /// The proof could not be made, for example because the request URI is
    /// not absolute.
    Proof(Error),
    /// The wrapped HTTP client failed.
    Http(E),
}

impl<E> From<Error> for DpopHttpClientError<E> {
    fn from(error: Error) -> Self {
        Self::Proof(error)
    }
}

impl<E> fmt::Display for DpopHttpClientError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Proof(_) => f.write_str("failed to create the DPoP proof"),
            Self::Http(_) => f.write_str("the HTTP client failed"),
        }
    }
}

impl<E: StdError + 'static> StdError for DpopHttpClientError<E> {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Proof(error) => Some(error),
            Self::Http(error) => Some(error),
        }
    }
}
