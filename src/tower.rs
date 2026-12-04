//! A [tower](https://docs.rs/tower) layer for resource servers that accept
//! DPoP-bound access tokens (RFC 9449 section 7), for axum, tonic, hyper
//! and other tower services.
//!
//! [`DpopLayer`] reads the `Authorization` and `DPoP` headers of each
//! request, asks a [`TokenValidator`] whether the access token is valid and
//! which key it is bound to, checks the proof with a [`Verifier`], and
//! passes the request on with an [`Authenticated`] in its extensions. Every other request gets the
//! response RFC 9449 describes, without reaching the inner service:
//!
//! | Request | Response |
//! | --- | --- |
//! | No `Authorization`, or a scheme the layer does not take | `401`, `WWW-Authenticate: DPoP algs="..."` (figure 15) |
//! | A token the [`TokenValidator`] refuses, or not bound to a key | `401`, `error="invalid_token"` |
//! | A proof that fails a check of section 4.3, or a replay | `401`, `error="invalid_dpop_proof"` |
//! | A proof from another key than the token's | `401`, `error="invalid_token"` (figure 16) |
//! | No nonce, or a stale one, with a [`NoncePolicy`] | `401`, `error="use_dpop_nonce"` and `DPoP-Nonce` (figure 24) |
//! | More than one `Authorization` header, or a malformed one | `400`, `error="invalid_request"` (figure 19) |
//! | A DPoP-bound token sent as `Bearer` | `401`, `Bearer error="invalid_token"` (section 7.2) |
//! | The token, the replay store or the nonce policy could not be checked | `503` |
//!
//! Scheme names are matched without regard to case (RFC 9110 section
//! 11.1). Browser clients need `WWW-Authenticate` and `DPoP-Nonce` in
//! `Access-Control-Expose-Headers` to read them (section 7.1); that is up
//! to the CORS layer.
//!
//! ```
//! use std::convert::Infallible;
//!
//! use http::request::Parts;
//! use oauth_dpop::tower::{Authenticated, DpopLayer, TokenError, TokenValidator, ValidToken};
//! use oauth_dpop::verifier::Verifier;
//! use oauth_dpop::{DpopKey, ProtectedResourceAuth};
//! use tower::{Layer, ServiceExt, service_fn};
//!
//! /// Validates access tokens: checks a JWT and reads its `cnf.jkt`, or
//! /// asks the authorization server (token introspection).
//! struct Tokens {
//!     jkt: String,
//! }
//!
//! impl TokenValidator for Tokens {
//!     /// What the inner service gets: here the token's subject.
//!     type Principal = String;
//!
//!     async fn validate(&self, access_token: &str, _: &Parts) -> Result<ValidToken<String>, TokenError> {
//!         match access_token {
//!             "token-1" => Ok(ValidToken::bound("alice".to_owned(), self.jkt.clone())),
//!             _ => Err(TokenError::Invalid),
//!         }
//!     }
//! }
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let client = ProtectedResourceAuth::new(DpopKey::generate()?);
//! let tokens = Tokens { jkt: client.key().jkt() };
//!
//! // The URL clients use to reach this server, which may differ from the
//! // one the server sees behind a reverse proxy.
//! let layer = DpopLayer::new(Verifier::new(), tokens, "https://api.example.com")?;
//! let service = layer.layer(service_fn(|request: http::Request<String>| async move {
//!     let auth = request.extensions().get::<Authenticated<String>>().unwrap();
//!     Ok::<_, Infallible>(http::Response::new(format!("hello {}", auth.principal())))
//! }));
//!
//! // A client's request, as the server sees it.
//! let headers = client.headers("GET", "https://api.example.com/items", "token-1")?;
//! let request = http::Request::get("/items")
//!     .header("authorization", headers.authorization)
//!     .header("dpop", headers.dpop)
//!     .body(String::new())?;
//! let response = service.oneshot(request).await?;
//! assert_eq!(response.body(), "hello alice");
//! # Ok(())
//! # }
//! # tokio::runtime::Runtime::new().unwrap().block_on(run()).unwrap();
//! ```
//!
//! With axum, add the layer to the routes it protects:
//! `Router::new().route("/items", get(items)).layer(layer)`, and read the
//! principal with `Extension<Authenticated<P>>`. `Router::nest` takes its
//! prefix off the path before inner layers see it, so a layer inside a
//! nested router needs that prefix in its external URL (or goes on the
//! outer router).

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::header::{AUTHORIZATION, CACHE_CONTROL, FORWARDED, HeaderName, WWW_AUTHENTICATE};
use http::request::Parts;
use http::{HeaderMap, HeaderValue, StatusCode};
use tower_layer::Layer;
use tower_service::Service;

use crate::verifier::{
    BoxError, MemoryReplayStore, NoNonce, NoncePolicy, ReplayStore, Request, Verifier, VerifyError,
};
use crate::{Error, syntax};

const DPOP: HeaderName = HeaderName::from_static("dpop");
const DPOP_NONCE: HeaderName = HeaderName::from_static("dpop-nonce");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");

/// Validates access tokens for a [`DpopLayer`] and says which key each one
/// is bound to.
///
/// How a token is validated is up to the server: check a JWT's signature,
/// issuer, audience and expiry and read its `cnf.jkt` (RFC 9449 section
/// 6.1), or ask the authorization server with token introspection (section
/// 6.2, `cnf.jkt` in the response). The layer then checks that the DPoP
/// proof was signed with that key.
///
/// Implement it with an `async fn`. For a validator chosen at run time, use
/// `Arc<dyn DynTokenValidator<P>>`, which implements this trait.
pub trait TokenValidator: Send + Sync {
    /// What the inner service receives in [`Authenticated`]: the token's
    /// claims, a user ID.
    type Principal: Clone + Send + Sync + 'static;

    /// Validates `access_token`, which came in `request`. The request is
    /// there for validation that depends on it, such as the audience a
    /// host or path expects; most validators need only the token.
    fn validate(
        &self,
        access_token: &str,
        request: &Parts,
    ) -> impl Future<Output = Result<ValidToken<Self::Principal>, TokenError>> + Send;
}

mod sealed {
    pub trait Sealed {}
}

impl<T: TokenValidator> sealed::Sealed for T {}

/// The dyn-compatible form of [`TokenValidator`], implemented for every
/// `TokenValidator`. `Arc<dyn DynTokenValidator<P>>` and `Box<dyn
/// DynTokenValidator<P>>` are token validators.
///
/// It is sealed: implement [`TokenValidator`] instead.
pub trait DynTokenValidator<P>: sealed::Sealed + Send + Sync {
    /// [`TokenValidator::validate`], with the future boxed.
    fn validate_boxed<'a>(
        &'a self,
        access_token: &'a str,
        request: &'a Parts,
    ) -> Pin<Box<dyn Future<Output = Result<ValidToken<P>, TokenError>> + Send + 'a>>;
}

impl<T: TokenValidator> DynTokenValidator<T::Principal> for T {
    fn validate_boxed<'a>(
        &'a self,
        access_token: &'a str,
        request: &'a Parts,
    ) -> Pin<Box<dyn Future<Output = Result<ValidToken<T::Principal>, TokenError>> + Send + 'a>>
    {
        Box::pin(self.validate(access_token, request))
    }
}

impl<P: Clone + Send + Sync + 'static> TokenValidator for dyn DynTokenValidator<P> + '_ {
    type Principal = P;

    async fn validate(
        &self,
        access_token: &str,
        request: &Parts,
    ) -> Result<ValidToken<P>, TokenError> {
        self.validate_boxed(access_token, request).await
    }
}

impl<T: TokenValidator + ?Sized> TokenValidator for Arc<T> {
    type Principal = T::Principal;

    fn validate(
        &self,
        access_token: &str,
        request: &Parts,
    ) -> impl Future<Output = Result<ValidToken<Self::Principal>, TokenError>> + Send {
        (**self).validate(access_token, request)
    }
}

impl<T: TokenValidator + ?Sized> TokenValidator for Box<T> {
    type Principal = T::Principal;

    fn validate(
        &self,
        access_token: &str,
        request: &Parts,
    ) -> impl Future<Output = Result<ValidToken<Self::Principal>, TokenError>> + Send {
        (**self).validate(access_token, request)
    }
}

/// A valid access token, from [`TokenValidator::validate`].
#[derive(Debug, Clone)]
pub struct ValidToken<P> {
    principal: P,
    jkt: Option<String>,
}

impl<P> ValidToken<P> {
    /// A token bound to the key with the JWK SHA-256 thumbprint `jkt`: its
    /// `cnf.jkt` (RFC 9449 section 6).
    pub fn bound(principal: P, jkt: impl Into<String>) -> Self {
        Self {
            principal,
            jkt: Some(jkt.into()),
        }
    }

    /// A token bound to no key: a bearer token (RFC 6750). The layer takes
    /// it only under the `Bearer` scheme, with
    /// [`DpopLayer::accept_bearer`].
    ///
    /// A token with any confirmation (`cnf`), such as a certificate-bound
    /// token's `x5t#S256` (RFC 8705), is bound: refuse it with
    /// [`TokenError::Invalid`] rather than pass it off as unbound.
    pub fn unbound(principal: P) -> Self {
        Self {
            principal,
            jkt: None,
        }
    }
}

/// Why [`TokenValidator::validate`] refused a token.
#[derive(Debug)]
#[non_exhaustive]
pub enum TokenError {
    /// The token is unknown, expired, revoked or not meant for this server.
    /// The layer answers `401` with `error="invalid_token"`.
    Invalid,
    /// The token could not be checked, say because the introspection
    /// endpoint did not answer. The layer answers `503`.
    Unavailable(BoxError),
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TokenError::Invalid => f.write_str("invalid access token"),
            TokenError::Unavailable(error) => {
                write!(f, "the access token could not be checked: {error}")
            }
        }
    }
}

impl std::error::Error for TokenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            TokenError::Unavailable(error) => Some(error.as_ref()),
            TokenError::Invalid => None,
        }
    }
}

/// What a [`DpopLayer`] puts in the extensions of a request it lets
/// through.
#[derive(Clone)]
pub struct Authenticated<P> {
    principal: P,
    access_token: String,
    jkt: Option<String>,
}

impl<P> Authenticated<P> {
    /// The principal the [`TokenValidator`] returned.
    pub fn principal(&self) -> &P {
        &self.principal
    }

    /// The principal the [`TokenValidator`] returned.
    pub fn into_principal(self) -> P {
        self.principal
    }

    /// The access token.
    pub fn access_token(&self) -> &str {
        &self.access_token
    }

    /// The JWK SHA-256 thumbprint of the key the token is bound to and the
    /// proof was signed with; `None` for a bearer token taken with
    /// [`DpopLayer::accept_bearer`].
    pub fn jkt(&self) -> Option<&str> {
        self.jkt.as_deref()
    }
}

impl<P: fmt::Debug> fmt::Debug for Authenticated<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authenticated")
            .field("principal", &self.principal)
            .field("access_token", &"<redacted>")
            .field("jkt", &self.jkt)
            .finish()
    }
}

/// A tower layer that lets through only requests with a valid DPoP-bound
/// access token and proof. See the [module docs](self).
pub struct DpopLayer<V, R = MemoryReplayStore, N = NoNonce> {
    core: Arc<Core<V, R, N>>,
    config: Arc<Config>,
}

struct Core<V, R, N> {
    verifier: Verifier<R, N>,
    validator: V,
    /// The `algs` challenge parameter (RFC 9449 section 7.1).
    algs: String,
}

#[derive(Debug, Clone)]
struct Config {
    scheme: String,
    host: String,
    /// The external path prefix, without a trailing slash.
    prefix: String,
    proxy: Option<ProxyHeaders>,
    accept_bearer: bool,
}

/// The headers a reverse proxy reports the client's scheme and host in,
/// for [`DpopLayer::trust_proxy_headers`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyHeaders {
    /// `proto` and `host` of the last element of `Forwarded` (RFC 7239).
    /// `X-Forwarded-*` are not read.
    Forwarded,
    /// The last values of `X-Forwarded-Proto` and `X-Forwarded-Host`.
    /// `Forwarded` is not read.
    XForwarded,
    /// The last value of `X-Forwarded-Proto`, with the host from the
    /// external URL: for proxies that set no host header, such as AWS
    /// load balancers and Cloudflare.
    XForwardedProto,
}

impl<V: TokenValidator, R: ReplayStore, N: NoncePolicy> DpopLayer<V, R, N> {
    /// A layer that checks proofs with `verifier` and access tokens with
    /// `validator`.
    ///
    /// `external_url` is the URL clients use to reach this server, which
    /// their proofs name in `htu` (RFC 9449 section 4.3, check 9): the
    /// scheme, host and port, and the path prefix if a reverse proxy strips
    /// one, as in `https://api.example.com` or `https://example.com/api`.
    /// The request path is appended to it. The `Host` header and the URI
    /// the server sees are not used, since behind a proxy they differ from
    /// what the client signed; see
    /// [`DpopLayer::trust_proxy_headers`] for proxies that report them.
    ///
    /// Fails with [`Error::InvalidUri`] unless `external_url` is an
    /// absolute `http` or `https` URL without user information, query or
    /// fragment.
    pub fn new(verifier: Verifier<R, N>, validator: V, external_url: &str) -> Result<Self, Error> {
        if external_url.contains(['?', '#']) {
            return Err(Error::InvalidUri);
        }
        let normalized = syntax::normalize_htu(external_url).ok_or(Error::InvalidUri)?;
        let (scheme, rest) = normalized.split_once("://").ok_or(Error::InvalidUri)?;
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let algs = verifier
            .algorithms()
            .iter()
            .map(|alg| alg.name())
            .collect::<Vec<_>>()
            .join(" ");
        Ok(Self {
            config: Arc::new(Config {
                scheme: scheme.to_owned(),
                host: host.to_owned(),
                prefix: path.trim_end_matches('/').to_owned(),
                proxy: None,
                accept_bearer: false,
            }),
            core: Arc::new(Core {
                verifier,
                validator,
                algs,
            }),
        })
    }
}

impl<V, R, N> DpopLayer<V, R, N> {
    /// Also takes access tokens that are not bound to a key under the
    /// `Bearer` scheme (RFC 6750), as while clients move to DPoP. A
    /// DPoP-bound token sent as `Bearer` is still refused (RFC 9449
    /// section 7.2), and challenges name both schemes (figure 17).
    pub fn accept_bearer(mut self) -> Self {
        Arc::make_mut(&mut self.config).accept_bearer = true;
        self
    }

    /// Takes the scheme and host of the request from the reverse proxy in
    /// front of the server, in the `headers` it sets. A host from the proxy
    /// replaces the host and port of the external URL (`X-Forwarded-Port`
    /// is not read); what the proxy leaves out, and the path prefix, come
    /// from the external URL.
    ///
    /// Clients can send these headers too. Choose only headers the proxy
    /// sets on every request, replacing or appending to what the client
    /// sent, and strips otherwise: the layer reads the last value, which is
    /// then the proxy's. A `Forwarded` value must follow the grammar of RFC
    /// 7239 section 4, or the request is refused with `400`, since a lenient
    /// reading lets a client hide the proxy's element (behind an open
    /// quote, say). So is a host that is not `host[:port]` or a scheme
    /// other than `http` or `https`.
    pub fn trust_proxy_headers(mut self, headers: ProxyHeaders) -> Self {
        Arc::make_mut(&mut self.config).proxy = Some(headers);
        self
    }

    /// The verifier, to issue nonces ahead of time with
    /// [`HmacNonces::issue`](crate::verifier::HmacNonces::issue), say.
    pub fn verifier(&self) -> &Verifier<R, N> {
        &self.core.verifier
    }

    /// The token validator.
    pub fn validator(&self) -> &V {
        &self.core.validator
    }
}

impl<V, R, N> Clone for DpopLayer<V, R, N> {
    fn clone(&self) -> Self {
        Self {
            core: self.core.clone(),
            config: self.config.clone(),
        }
    }
}

impl<V, R, N> fmt::Debug for DpopLayer<V, R, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpopLayer")
            .field("config", &self.config)
            .field("algs", &self.core.algs)
            .finish_non_exhaustive()
    }
}

impl<S, V, R, N> Layer<S> for DpopLayer<V, R, N> {
    type Service = DpopService<S, V, R, N>;

    fn layer(&self, inner: S) -> Self::Service {
        DpopService {
            inner,
            core: self.core.clone(),
            config: self.config.clone(),
        }
    }
}

/// The service a [`DpopLayer`] wraps around another.
pub struct DpopService<S, V, R = MemoryReplayStore, N = NoNonce> {
    inner: S,
    core: Arc<Core<V, R, N>>,
    config: Arc<Config>,
}

impl<S: Clone, V, R, N> Clone for DpopService<S, V, R, N> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            core: self.core.clone(),
            config: self.config.clone(),
        }
    }
}

impl<S: fmt::Debug, V, R, N> fmt::Debug for DpopService<S, V, R, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpopService")
            .field("inner", &self.inner)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<S, V, R, N, ReqBody, ResBody> Service<http::Request<ReqBody>> for DpopService<S, V, R, N>
where
    S: Service<http::Request<ReqBody>, Response = http::Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send,
    V: TokenValidator + 'static,
    R: ReplayStore + 'static,
    N: NoncePolicy + 'static,
    ReqBody: Send + 'static,
    ResBody: Default,
{
    type Response = http::Response<ResBody>;
    type Error = S::Error;
    type Future = ResponseFuture<ResBody, S::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: http::Request<ReqBody>) -> Self::Future {
        // The inner service that was polled ready goes into the future.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let core = self.core.clone();
        let config = self.config.clone();
        ResponseFuture(Box::pin(async move {
            let (mut parts, body) = request.into_parts();
            let (authenticated, next_nonce) = match core.authenticate(&config, &parts).await {
                Ok(ok) => ok,
                Err(rejection) => return Ok(rejection.into_response()),
            };
            parts.extensions.insert(authenticated);
            let mut response = inner.call(http::Request::from_parts(parts, body)).await?;
            if let Some(nonce) = next_nonce {
                // RFC 9449 section 8.2, which section 9 applies to
                // resource servers.
                set_nonce(response.headers_mut(), &nonce);
            }
            Ok(response)
        }))
    }
}

/// The response future of [`DpopService`].
pub struct ResponseFuture<B, E>(Pin<Box<dyn Future<Output = Result<http::Response<B>, E>> + Send>>);

impl<B, E> Future for ResponseFuture<B, E> {
    type Output = Result<http::Response<B>, E>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.0.as_mut().poll(cx)
    }
}

impl<B, E> fmt::Debug for ResponseFuture<B, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseFuture").finish_non_exhaustive()
    }
}

/// The scheme of an `Authorization` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Dpop,
    Bearer,
    Other,
}

/// Which challenges carry the error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ErrorIn {
    Dpop,
    Bearer,
    Both,
}

/// A response that refuses the request.
struct Rejection {
    status: StatusCode,
    www_authenticate: Option<String>,
    nonce: Option<String>,
}

impl Rejection {
    fn unavailable() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            www_authenticate: None,
            nonce: None,
        }
    }

    fn into_response<T: Default>(self) -> http::Response<T> {
        let mut response = http::Response::new(T::default());
        *response.status_mut() = self.status;
        let headers = response.headers_mut();
        if let Some(Ok(value)) = self.www_authenticate.map(HeaderValue::try_from) {
            headers.insert(WWW_AUTHENTICATE, value);
        }
        if let Some(nonce) = self.nonce {
            set_nonce(headers, &nonce);
        }
        response
    }
}

/// Adds `DPoP-Nonce` and makes the response uncacheable, so that a cache
/// does not hand out a stale nonce (RFC 9449 section 8.2). A
/// `Cache-Control` the inner service set is replaced.
fn set_nonce(headers: &mut HeaderMap, nonce: &str) {
    if let Ok(value) = HeaderValue::try_from(nonce) {
        headers.insert(DPOP_NONCE, value);
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

impl<V: TokenValidator, R: ReplayStore, N: NoncePolicy> Core<V, R, N> {
    async fn authenticate(
        &self,
        config: &Config,
        parts: &Parts,
    ) -> Result<(Authenticated<V::Principal>, Option<String>), Rejection> {
        let mut values = parts.headers.get_all(AUTHORIZATION).iter();
        let value = match (values.next(), values.next()) {
            (None, _) => return Err(self.challenge(config)),
            (Some(value), None) => value,
            // RFC 6750 section 3.1 and RFC 9449 figure 19.
            (Some(_), Some(_)) => {
                let both = if config.accept_bearer {
                    ErrorIn::Both
                } else {
                    ErrorIn::Dpop
                };
                return Err(self.error(
                    config,
                    both,
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "Multiple methods used to include access token",
                ));
            }
        };
        match credentials(value.as_bytes()) {
            (Scheme::Dpop, token) => self.dpop(config, parts, token).await,
            (Scheme::Bearer, token) if config.accept_bearer => self
                .bearer(config, parts, token)
                .await
                .map(|auth| (auth, None)),
            // An unsupported scheme counts as no credentials (RFC 6750
            // section 3.1).
            _ => Err(self.challenge(config)),
        }
    }

    async fn dpop(
        &self,
        config: &Config,
        parts: &Parts,
        token: Option<&str>,
    ) -> Result<(Authenticated<V::Principal>, Option<String>), Rejection> {
        let dpop_error = |status, code, description| {
            self.error(config, ErrorIn::Dpop, status, code, description)
        };
        let token = token.ok_or_else(|| {
            dpop_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Malformed Authorization header",
            )
        })?;
        let valid = match self.validator.validate(token, parts).await {
            Ok(valid) => valid,
            Err(TokenError::Invalid) => {
                return Err(dpop_error(
                    StatusCode::UNAUTHORIZED,
                    "invalid_token",
                    "Invalid token",
                ));
            }
            Err(TokenError::Unavailable(_)) => return Err(Rejection::unavailable()),
        };
        // RFC 9449 section 7.1: the proof's key must match the one the
        // token is bound to, so a token bound to none cannot pass.
        let Some(jkt) = valid.jkt else {
            return Err(dpop_error(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "The access token is not DPoP-bound",
            ));
        };
        let uri = config.target_uri(parts).ok_or_else(|| {
            dpop_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "The request URI is not valid",
            )
        })?;
        // Every DPoP header, so that more than one is refused (section
        // 4.3, check 1). A value that is not visible ASCII is no JWT.
        let proofs = parts
            .headers
            .get_all(DPOP)
            .iter()
            .map(|value| value.to_str().unwrap_or(""));
        let request =
            Request::new(parts.method.as_str(), &uri, proofs).with_access_token(token, &jkt);
        match self.verifier.verify(&request).await {
            Ok(verified) => Ok((
                Authenticated {
                    principal: valid.principal,
                    access_token: token.to_owned(),
                    jkt: Some(jkt.clone()),
                },
                verified.next_nonce().map(str::to_owned),
            )),
            Err(error) => Err(self.verify_rejection(config, error)),
        }
    }

    async fn bearer(
        &self,
        config: &Config,
        parts: &Parts,
        token: Option<&str>,
    ) -> Result<Authenticated<V::Principal>, Rejection> {
        let bearer_error = |status, code, description| {
            self.error(config, ErrorIn::Bearer, status, code, description)
        };
        let token = token.ok_or_else(|| {
            bearer_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Malformed Authorization header",
            )
        })?;
        let valid = match self.validator.validate(token, parts).await {
            Ok(valid) => valid,
            Err(TokenError::Invalid) => {
                return Err(bearer_error(
                    StatusCode::UNAUTHORIZED,
                    "invalid_token",
                    "Invalid token",
                ));
            }
            Err(TokenError::Unavailable(_)) => return Err(Rejection::unavailable()),
        };
        // RFC 9449 section 7.2: a resource server that takes both schemes
        // "MUST reject a DPoP-bound access token received as a bearer
        // token".
        if valid.jkt.is_some() {
            return Err(bearer_error(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "DPoP-bound access token sent as a Bearer token",
            ));
        }
        Ok(Authenticated {
            principal: valid.principal,
            access_token: token.to_owned(),
            jkt: None,
        })
    }

    fn verify_rejection(&self, config: &Config, error: VerifyError) -> Rejection {
        let (status, code) = match &error {
            VerifyError::InvalidProof(_) => (StatusCode::UNAUTHORIZED, "invalid_dpop_proof"),
            // Figure 16.
            VerifyError::KeyMismatch => (StatusCode::UNAUTHORIZED, "invalid_token"),
            // Section 9 and figure 24.
            VerifyError::UseNonce(_) => (StatusCode::UNAUTHORIZED, "use_dpop_nonce"),
            VerifyError::InvalidRequestUri => (StatusCode::BAD_REQUEST, "invalid_request"),
            VerifyError::Unavailable(_) => return Rejection::unavailable(),
        };
        let mut rejection = self.error(config, ErrorIn::Dpop, status, code, error.description());
        if let VerifyError::UseNonce(nonce) = error {
            rejection.nonce = Some(nonce);
        }
        rejection
    }

    /// `401` with the challenges and no error: no credentials, or a scheme
    /// the layer does not take (RFC 6750 section 3.1, RFC 9449 figures 15
    /// and 17).
    fn challenge(&self, config: &Config) -> Rejection {
        Rejection {
            status: StatusCode::UNAUTHORIZED,
            www_authenticate: Some(self.www_authenticate(config, None)),
            nonce: None,
        }
    }

    fn error(
        &self,
        config: &Config,
        target: ErrorIn,
        status: StatusCode,
        code: &str,
        description: &str,
    ) -> Rejection {
        Rejection {
            status,
            www_authenticate: Some(
                self.www_authenticate(config, Some((target, code, description))),
            ),
            nonce: None,
        }
    }

    /// The `WWW-Authenticate` value (RFC 9110 section 11.6.1): `Bearer`
    /// first when the layer takes it, as in RFC 9449 figures 17 to 19, then
    /// `DPoP` with `algs`. The error goes in the challenge of the scheme
    /// the client used (section 7.2).
    fn www_authenticate(&self, config: &Config, error: Option<(ErrorIn, &str, &str)>) -> String {
        let params = |target: ErrorIn| match error {
            Some((t, code, description)) if t == target || t == ErrorIn::Both => {
                vec![
                    format!("error=\"{code}\""),
                    format!("error_description=\"{description}\""),
                ]
            }
            _ => Vec::new(),
        };
        let mut challenges = Vec::new();
        if config.accept_bearer {
            let params = params(ErrorIn::Bearer);
            challenges.push(if params.is_empty() {
                "Bearer".to_owned()
            } else {
                format!("Bearer {}", params.join(", "))
            });
        }
        let mut params = params(ErrorIn::Dpop);
        if !self.algs.is_empty() {
            params.push(format!("algs=\"{}\"", self.algs));
        }
        challenges.push(if params.is_empty() {
            "DPoP".to_owned()
        } else {
            format!("DPoP {}", params.join(", "))
        });
        challenges.join(", ")
    }
}

impl Config {
    /// The URI the client addressed: the external scheme, host and path
    /// prefix, then the request's path and query.
    fn target_uri(&self, parts: &Parts) -> Option<String> {
        // The query plays no part in `htu`; `path` is `/` for an
        // absolute-form URI with an empty path.
        let path = parts.uri.path();
        if !path.starts_with('/') {
            return None;
        }
        let (proto, host) = match &self.proxy {
            Some(trusted) => proxy_reported(&parts.headers, trusted).ok()?,
            None => (None, None),
        };
        let scheme = match proto {
            Some(proto) if proto.eq_ignore_ascii_case("https") => "https",
            Some(proto) if proto.eq_ignore_ascii_case("http") => "http",
            Some(_) => return None,
            None => &self.scheme,
        };
        let host = match host {
            Some(host) if syntax::is_host_port(&host) => host,
            Some(_) => return None,
            None => self.host.clone(),
        };
        Some(format!("{scheme}://{host}{}{path}", self.prefix))
    }
}

/// A scheme and host from a proxy.
type Reported = (Option<String>, Option<String>);

/// The `proto` and `host` the proxy reported in the headers `trusted`, or
/// `Err` when they are malformed.
fn proxy_reported(headers: &HeaderMap, trusted: &ProxyHeaders) -> Result<Reported, ()> {
    match trusted {
        ProxyHeaders::Forwarded => last_forwarded_element(headers),
        ProxyHeaders::XForwarded => Ok((
            last_value(headers, &X_FORWARDED_PROTO)?,
            last_value(headers, &X_FORWARDED_HOST)?,
        )),
        ProxyHeaders::XForwardedProto => Ok((last_value(headers, &X_FORWARDED_PROTO)?, None)),
    }
}

/// The last value of the comma-separated list in the fields `name`: `Ok(None)`
/// without such a field, `Err` if the last field is not visible ASCII or
/// ends in an empty value.
fn last_value(headers: &HeaderMap, name: &HeaderName) -> Result<Option<String>, ()> {
    let Some(field) = headers.get_all(name).iter().next_back() else {
        return Ok(None);
    };
    let field = field.to_str().map_err(|_| ())?;
    let last = field.rsplit(',').next().unwrap_or("").trim();
    if last.is_empty() {
        return Err(());
    }
    Ok(Some(last.to_owned()))
}

/// `proto` and `host` of the last element of all `Forwarded` fields, each
/// parsed to the grammar of RFC 7239 section 4:
///
/// ```text
/// Forwarded         = 1#forwarded-element
/// forwarded-element = [ forwarded-pair ] *( ";" [ forwarded-pair ] )
/// forwarded-pair    = token "=" value
/// value             = token / quoted-string
/// ```
///
/// A parameter may occur once per element. Anything else is `Err`.
fn last_forwarded_element(headers: &HeaderMap) -> Result<Reported, ()> {
    let mut last = (None, None);
    for field in headers.get_all(FORWARDED) {
        let mut rest = field.to_str().map_err(|_| ())?.as_bytes();
        loop {
            // One element: pairs separated by `;`.
            let mut names = HashSet::new();
            let (mut proto, mut host) = (None, None);
            loop {
                rest = rest.trim_ascii_start();
                if !matches!(rest.first(), None | Some(b';' | b',')) {
                    let (name, after) = take_token(rest)?;
                    let (value, after) = take_value(after.strip_prefix(b"=").ok_or(())?)?;
                    let name = name.to_ascii_lowercase();
                    match name.as_str() {
                        "proto" => proto = Some(value),
                        "host" => host = Some(value),
                        _ => {}
                    }
                    if !names.insert(name) {
                        return Err(());
                    }
                    rest = after.trim_ascii_start();
                }
                match rest.split_first() {
                    Some((b';', after)) => rest = after,
                    _ => break,
                }
            }
            if !names.is_empty() {
                last = (proto, host);
            }
            match rest.split_first() {
                None => break,
                Some((b',', after)) => rest = after,
                Some(_) => return Err(()),
            }
        }
    }
    Ok(last)
}

/// A leading `token` (RFC 9110 section 5.6.2), which must not be empty.
fn take_token(s: &[u8]) -> Result<(String, &[u8]), ()> {
    let end = s
        .iter()
        .position(|&b| !(b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)))
        .unwrap_or(s.len());
    if end == 0 {
        return Err(());
    }
    Ok((String::from_utf8_lossy(&s[..end]).into_owned(), &s[end..]))
}

/// A leading `token` or `quoted-string` (RFC 9110 section 5.6.4), unquoted.
fn take_value(s: &[u8]) -> Result<(String, &[u8]), ()> {
    let Some(mut rest) = s.strip_prefix(b"\"") else {
        return take_token(s);
    };
    let mut value = String::new();
    loop {
        match rest.split_first() {
            Some((b'"', after)) => return Ok((value, after)),
            Some((b'\\', after)) => match after.split_first() {
                Some((&b, after)) if b == b'\t' || (b' '..=b'~').contains(&b) => {
                    value.push(char::from(b));
                    rest = after;
                }
                _ => return Err(()),
            },
            Some((&b, after)) if b == b'\t' || (b' '..=b'~').contains(&b) => {
                value.push(char::from(b));
                rest = after;
            }
            // Unterminated, or a byte a quoted-string cannot hold.
            _ => return Err(()),
        }
    }
}

/// The scheme of an `Authorization` value and its `token68` credentials,
/// `None` when they are missing or malformed (RFC 9110 section 11.4, RFC
/// 9449 figure 12). Scheme names are case-insensitive (RFC 9110 section
/// 11.1).
fn credentials(value: &[u8]) -> (Scheme, Option<&str>) {
    let value = value.trim_ascii();
    let (scheme, rest) = match value.iter().position(|&b| b == b' ') {
        Some(space) => (&value[..space], value[space..].trim_ascii_start()),
        None => (value, &[][..]),
    };
    let scheme = if scheme.eq_ignore_ascii_case(b"DPoP") {
        Scheme::Dpop
    } else if scheme.eq_ignore_ascii_case(b"Bearer") {
        Scheme::Bearer
    } else {
        Scheme::Other
    };
    let token = std::str::from_utf8(rest)
        .ok()
        .filter(|token| syntax::is_token68(token));
    (scheme, token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_scheme_is_case_insensitive() {
        for value in ["DPoP abc", "dpop abc", "DPOP   abc", " dPoP abc "] {
            assert_eq!(credentials(value.as_bytes()), (Scheme::Dpop, Some("abc")));
        }
        assert_eq!(
            credentials(b"bearer a.b-c~=="),
            (Scheme::Bearer, Some("a.b-c~=="))
        );
        assert_eq!(
            credentials(b"Basic dXNlcg=="),
            (Scheme::Other, Some("dXNlcg=="))
        );
    }

    #[test]
    fn credentials_must_be_token68() {
        for value in [
            "DPoP",
            "DPoP ",
            "DPoP a b",
            "DPoP a,b",
            "DPoP \"a\"",
            "DPoP a=b",
        ] {
            assert_eq!(
                credentials(value.as_bytes()),
                (Scheme::Dpop, None),
                "{value}"
            );
        }
        assert_eq!(credentials(b"DPoP \xff"), (Scheme::Dpop, None));
        assert_eq!(credentials(b"DPoPabc"), (Scheme::Other, None));
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(*name, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    fn reported(pairs: &[(&'static str, &str)], trusted: ProxyHeaders) -> Result<Reported, ()> {
        proxy_reported(&headers(pairs), &trusted)
    }

    fn some(proto: &str, host: &str) -> Result<Reported, ()> {
        Ok((Some(proto.to_owned()), Some(host.to_owned())))
    }

    #[test]
    fn forwarded_takes_the_last_element_of_all_fields() {
        let pairs = [
            ("forwarded", "for=1.2.3.4;host=evil.example;proto=http"),
            (
                "forwarded",
                "for=5.6.7.8, for=9.9.9.9;Proto=HTTPS;Host=\"api.example.com:8443\"",
            ),
            ("x-forwarded-host", "ignored.example"),
        ];
        assert_eq!(
            reported(&pairs, ProxyHeaders::Forwarded),
            some("HTTPS", "api.example.com:8443")
        );
        // Quoted-pairs, empty elements and pairs, and an element that
        // reports neither.
        assert_eq!(
            reported(
                &[("forwarded", "host=\"a\\.example\";;proto=https,, ")],
                ProxyHeaders::Forwarded
            ),
            some("https", "a.example")
        );
        assert_eq!(
            reported(
                &[("forwarded", "host=a.example, for=192.0.2.1")],
                ProxyHeaders::Forwarded
            ),
            Ok((None, None))
        );
        assert_eq!(reported(&[], ProxyHeaders::Forwarded), Ok((None, None)));
    }

    #[test]
    fn malformed_forwarded_is_refused() {
        for value in [
            // The proxy's element would land inside the client's open quote.
            "host=evil.example;x=\", for=192.0.2.1;host=api.example.com;proto=https",
            // RFC 7239 section 4: once per element.
            "host=evil.example;host=api.example.com",
            // A port needs quotes: `:` is not a token character.
            "host=api.example.com:8443",
            "host",
            "host=",
            "=x",
            "host=a b",
            "host=\"a\\",
        ] {
            assert_eq!(
                reported(&[("forwarded", value)], ProxyHeaders::Forwarded),
                Err(()),
                "{value}"
            );
        }
        // Bytes outside visible ASCII do not fall back to anything.
        let mut h = headers(&[("x-forwarded-host", "evil.example")]);
        h.append("forwarded", HeaderValue::from_bytes(b"host=\x80").unwrap());
        assert_eq!(proxy_reported(&h, &ProxyHeaders::Forwarded), Err(()));
    }

    #[test]
    fn each_choice_reads_only_its_headers() {
        let pairs = [
            ("forwarded", "host=evil.example;proto=http"),
            ("x-forwarded-proto", "http, https"),
            ("x-forwarded-host", "evil.example"),
            ("x-forwarded-host", "evil.example, api.example.com"),
        ];
        assert_eq!(
            reported(&pairs, ProxyHeaders::XForwarded),
            some("https", "api.example.com")
        );
        assert_eq!(
            reported(&pairs, ProxyHeaders::XForwardedProto),
            Ok((Some("https".to_owned()), None))
        );
        assert_eq!(
            reported(&pairs, ProxyHeaders::Forwarded),
            some("http", "evil.example")
        );
        assert_eq!(
            reported(
                &[("x-forwarded-host", "a.example, ")],
                ProxyHeaders::XForwarded
            ),
            Err(())
        );
    }
}
