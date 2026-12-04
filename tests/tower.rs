//! `DpopLayer` with proofs from `ProtectedResourceAuth`: the responses of
//! RFC 9449 sections 7.1, 7.2 and 9 (figures 15 to 19 and 24), the Bearer
//! downgrade, the external URL and forwarded headers.

#![cfg(feature = "tower")]

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::request::Parts;
use http::{HeaderValue, Response, StatusCode, header};
use oauth_dpop::tower::{
    Authenticated, DpopLayer, DynTokenValidator, ProxyHeaders, TokenError, TokenValidator,
    ValidToken,
};
use oauth_dpop::verifier::{
    Algorithm, BoxError, HmacNonces, NoncePolicy, ReplayEntry, ReplayStore, Verifier,
};
use oauth_dpop::{DpopKey, Error, ProtectedResourceAuth};
use tower::{Layer, ServiceExt, service_fn};

const EXTERNAL: &str = "https://api.example.com";
/// RFC 9449 section 6.1: the thumbprint of the RFC's example key, which no
/// client here holds.
const RFC_JKT: &str = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";
const ALL_ALGS: &str = "ES256 ES384 ES512 PS256 PS384 PS512 RS256 RS384 RS512 Ed25519 EdDSA";

/// Access tokens by name: `bound` to the client's key, `other-key` bound to
/// a key the client does not hold, `plain` bound to none, `down` when the
/// introspection endpoint does not answer.
struct Tokens {
    jkt: String,
}

impl TokenValidator for Tokens {
    type Principal = String;

    async fn validate(
        &self,
        access_token: &str,
        _: &Parts,
    ) -> Result<ValidToken<String>, TokenError> {
        match access_token {
            "bound" => Ok(ValidToken::bound("alice".to_owned(), self.jkt.clone())),
            "other-key" => Ok(ValidToken::bound("bob".to_owned(), RFC_JKT)),
            "plain" => Ok(ValidToken::unbound("carol".to_owned())),
            "down" => Err(TokenError::Unavailable("introspection timed out".into())),
            _ => Err(TokenError::Invalid),
        }
    }
}

/// The protected resource: answers with the principal and the key, and
/// asks caches to keep the answer for a minute.
async fn resource(request: http::Request<String>) -> Result<Response<String>, Infallible> {
    let auth = request
        .extensions()
        .get::<Authenticated<String>>()
        .expect("the layer adds Authenticated");
    let mut response = Response::new(format!(
        "{} {}",
        auth.principal(),
        auth.jkt().unwrap_or("bearer")
    ));
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("max-age=60"),
    );
    Ok(response)
}

async fn send<B, R, N>(
    layer: &DpopLayer<B, R, N>,
    request: http::Request<String>,
) -> Response<String>
where
    B: TokenValidator + 'static,
    R: ReplayStore + 'static,
    N: NoncePolicy + 'static,
{
    layer
        .layer(service_fn(resource))
        .oneshot(request)
        .await
        .unwrap()
}

fn client() -> ProtectedResourceAuth {
    ProtectedResourceAuth::new(DpopKey::generate().unwrap())
}

fn tokens(client: &ProtectedResourceAuth) -> Tokens {
    Tokens {
        jkt: client.key().jkt(),
    }
}

fn layer(client: &ProtectedResourceAuth) -> DpopLayer<Tokens> {
    DpopLayer::new(Verifier::new(), tokens(client), EXTERNAL).unwrap()
}

/// A request for `path` with these headers.
fn request(method: &str, path: &str, headers: &[(&str, &str)]) -> http::Request<String> {
    let mut builder = http::Request::builder().method(method).uri(path);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(String::new()).unwrap()
}

/// A DPoP request as the client sends it to `uri` and the server sees it
/// at `path`.
fn dpop_request(
    client: &ProtectedResourceAuth,
    uri: &str,
    path: &str,
    token: &str,
) -> http::Request<String> {
    let headers = client.headers("GET", uri, token).unwrap();
    request(
        "GET",
        path,
        &[
            ("authorization", &headers.authorization),
            ("dpop", &headers.dpop),
        ],
    )
}

fn www_authenticate(response: &Response<String>) -> &str {
    let mut values = response.headers().get_all(header::WWW_AUTHENTICATE).iter();
    let value = values.next().expect("WWW-Authenticate");
    assert!(values.next().is_none(), "one WWW-Authenticate field");
    value.to_str().unwrap()
}

fn header<'a>(response: &'a Response<String>, name: &str) -> Option<&'a str> {
    response.headers().get(name).map(|v| v.to_str().unwrap())
}

#[tokio::test]
async fn a_valid_proof_reaches_the_resource() {
    let client = client();
    let layer = layer(&client);
    let response = send(
        &layer,
        dpop_request(
            &client,
            "https://api.example.com/items?page=2",
            "/items?page=2",
            "bound",
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.body(), &format!("alice {}", client.key().jkt()));
    // No nonce, so the resource's own Cache-Control stays.
    assert_eq!(header(&response, "cache-control"), Some("max-age=60"));
    assert_eq!(header(&response, "dpop-nonce"), None);
}

#[tokio::test]
async fn scheme_names_are_case_insensitive() {
    // RFC 9110 section 11.1.
    let client = client();
    let layer = layer(&client);
    for scheme in ["dpop", "DPOP", "dPoP"] {
        let headers = client
            .headers("GET", "https://api.example.com/a", "bound")
            .unwrap();
        let authorization = headers.authorization.replace("DPoP", scheme);
        let request = request(
            "GET",
            "/a",
            &[("authorization", &authorization), ("dpop", &headers.dpop)],
        );
        assert_eq!(
            send(&layer, request).await.status(),
            StatusCode::OK,
            "{scheme}"
        );
    }
}

#[tokio::test]
async fn no_credentials_get_a_challenge_without_an_error() {
    let client = client();
    let response = send(&layer(&client), request("GET", "/a", &[])).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        www_authenticate(&response),
        format!("DPoP algs=\"{ALL_ALGS}\"")
    );

    // Figure 15.
    let verifier = Verifier::new().with_algorithms([Algorithm::Es256, Algorithm::Ps256]);
    let layer = DpopLayer::new(verifier, tokens(&client), EXTERNAL).unwrap();
    let response = send(&layer, request("GET", "/a", &[])).await;
    assert_eq!(www_authenticate(&response), r#"DPoP algs="ES256 PS256""#);
    // A scheme the layer does not take counts as no credentials (RFC 6750
    // section 3.1), Bearer included: the token is not even looked up, or
    // `down` would give 503.
    for authorization in ["Basic dXNlcjpwYXNz", "Bearer down", "Bearer bound"] {
        let response = send(
            &layer,
            request("GET", "/a", &[("authorization", authorization)]),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{authorization}"
        );
        assert_eq!(www_authenticate(&response), r#"DPoP algs="ES256 PS256""#);
    }

    // Figure 17.
    let response = send(&layer.accept_bearer(), request("GET", "/a", &[])).await;
    assert_eq!(
        www_authenticate(&response),
        r#"Bearer, DPoP algs="ES256 PS256""#
    );
}

#[tokio::test]
async fn figure_16_a_proof_from_another_key() {
    let client = client();
    let verifier = Verifier::new().with_algorithms([Algorithm::Es256]);
    let layer = DpopLayer::new(verifier, tokens(&client), EXTERNAL).unwrap();
    let response = send(
        &layer,
        dpop_request(&client, "https://api.example.com/a", "/a", "other-key"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        www_authenticate(&response),
        r#"DPoP error="invalid_token", error_description="Invalid DPoP key binding", algs="ES256""#
    );
}

#[tokio::test]
async fn figure_18_bearer_errors_go_in_the_bearer_challenge() {
    let client = client();
    let verifier = Verifier::new().with_algorithms([Algorithm::Es256, Algorithm::Ps256]);
    let layer = DpopLayer::new(verifier, tokens(&client), EXTERNAL)
        .unwrap()
        .accept_bearer();
    let response = send(
        &layer,
        request("GET", "/a", &[("authorization", "Bearer INVALID_TOKEN")]),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        www_authenticate(&response),
        r#"Bearer error="invalid_token", error_description="Invalid token", DPoP algs="ES256 PS256""#
    );
}

#[tokio::test]
async fn figure_19_two_methods_are_a_bad_request() {
    let client = client();
    let verifier = Verifier::new().with_algorithms([Algorithm::Es256, Algorithm::Ps256]);
    let layer = DpopLayer::new(verifier, tokens(&client), EXTERNAL).unwrap();
    let both = || {
        request(
            "GET",
            "/protectedresource",
            &[
                (
                    "authorization",
                    "Bearer Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU",
                ),
                (
                    "authorization",
                    "DPoP Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU",
                ),
            ],
        )
    };
    // The figure's parameters, with `algs` last in the DPoP challenge as in
    // figure 16: auth-params are named, so their order carries nothing.
    let response = send(&layer.clone().accept_bearer(), both()).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        www_authenticate(&response),
        concat!(
            r#"Bearer error="invalid_request", "#,
            r#"error_description="Multiple methods used to include access token", "#,
            r#"DPoP error="invalid_request", "#,
            r#"error_description="Multiple methods used to include access token", "#,
            r#"algs="ES256 PS256""#,
        )
    );
    // Without Bearer support, only the DPoP challenge.
    let response = send(&layer, both()).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        www_authenticate(&response),
        r#"DPoP error="invalid_request", error_description="Multiple methods used to include access token", algs="ES256 PS256""#
    );
}

#[tokio::test]
async fn figure_24_nonce_then_retry_then_next_nonce() {
    // RFC 9449 sections 8.2 and 9, with one clock for client and server.
    let now = Arc::new(AtomicU64::new(1_765_000_000));
    let clock = {
        let now = now.clone();
        move || UNIX_EPOCH + Duration::from_secs(now.load(Ordering::Relaxed))
    };
    let client = ProtectedResourceAuth::new(DpopKey::generate().unwrap().with_clock(clock.clone()));
    let verifier = Verifier::new()
        .with_clock(clock)
        .with_nonce_policy(HmacNonces::new(&[7; 32]));
    let layer = DpopLayer::new(verifier, tokens(&client), EXTERNAL).unwrap();
    let uri = "https://api.example.com/a";

    // No nonce yet: 401 use_dpop_nonce with one, uncacheable.
    let response = send(&layer, dpop_request(&client, uri, "/a", "bound")).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        www_authenticate(&response),
        format!(
            r#"DPoP error="use_dpop_nonce", error_description="A DPoP nonce is required", algs="{ALL_ALGS}""#
        )
    );
    assert_eq!(header(&response, "cache-control"), Some("no-store"));
    let nonce = header(&response, "dpop-nonce").expect("DPoP-Nonce");
    assert!(client.observe_response(uri, 401, [www_authenticate(&response)], Some(nonce)));

    // The retry carries it.
    let response = send(&layer, dpop_request(&client, uri, "/a", "bound")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(header(&response, "dpop-nonce"), None);

    // Past half its lifetime the nonce still passes, and the 200 carries
    // the next one, which replaces the resource's Cache-Control.
    now.fetch_add(
        HmacNonces::DEFAULT_LIFETIME.as_secs() / 2 + 1,
        Ordering::Relaxed,
    );
    let response = send(&layer, dpop_request(&client, uri, "/a", "bound")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let next = header(&response, "dpop-nonce").expect("next DPoP-Nonce");
    assert_ne!(next, nonce);
    assert_eq!(header(&response, "cache-control"), Some("no-store"));
    assert!(!client.observe_response(uri, 200, [""; 0], Some(next)));
    let response = send(&layer, dpop_request(&client, uri, "/a", "bound")).await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn bearer_downgrade_is_refused() {
    // RFC 9449 section 7.2: "MUST reject a DPoP-bound access token received
    // as a bearer token".
    let client = client();
    let layer = layer(&client).accept_bearer();
    let expected = format!(
        r#"Bearer error="invalid_token", error_description="DPoP-bound access token sent as a Bearer token", DPoP algs="{ALL_ALGS}""#
    );
    let response = send(
        &layer,
        request("GET", "/a", &[("authorization", "Bearer bound")]),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(www_authenticate(&response), expected);
    // A valid proof alongside does not change that.
    let headers = client
        .headers("GET", "https://api.example.com/a", "bound")
        .unwrap();
    let response = send(
        &layer,
        request(
            "GET",
            "/a",
            &[("authorization", "bearer bound"), ("dpop", &headers.dpop)],
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(www_authenticate(&response), expected);
}

#[tokio::test]
async fn unbound_tokens_pass_only_as_bearer_and_only_when_accepted() {
    let client = client();
    let layer = layer(&client);
    let bearer = layer.clone().accept_bearer();
    for authorization in ["Bearer plain", "bearer plain"] {
        let response = send(
            &bearer,
            request("GET", "/a", &[("authorization", authorization)]),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.body(), "carol bearer");
    }
    // Under the DPoP scheme there is no key to compare the proof's with.
    let response = send(
        &layer,
        dpop_request(&client, "https://api.example.com/a", "/a", "plain"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        www_authenticate(&response),
        format!(
            r#"DPoP error="invalid_token", error_description="The access token is not DPoP-bound", algs="{ALL_ALGS}""#
        )
    );
}

#[tokio::test]
async fn invalid_and_unavailable_tokens() {
    let client = client();
    let layer = layer(&client);
    let response = send(
        &layer,
        dpop_request(&client, "https://api.example.com/a", "/a", "unknown"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        www_authenticate(&response),
        format!(
            r#"DPoP error="invalid_token", error_description="Invalid token", algs="{ALL_ALGS}""#
        )
    );
    let response = send(
        &layer,
        dpop_request(&client, "https://api.example.com/a", "/a", "down"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.headers().get(header::WWW_AUTHENTICATE).is_none());
}

#[tokio::test]
async fn malformed_authorization_is_a_bad_request() {
    // RFC 6750 section 3.1: invalid_request, 400.
    let client = client();
    let layer = layer(&client);
    for authorization in ["DPoP", "DPoP a b", "DPoP \"bound\"", "DPoP a,b"] {
        let response = send(
            &layer,
            request("GET", "/a", &[("authorization", authorization)]),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "{authorization}"
        );
        assert_eq!(
            www_authenticate(&response),
            format!(
                r#"DPoP error="invalid_request", error_description="Malformed Authorization header", algs="{ALL_ALGS}""#
            )
        );
    }
}

#[tokio::test]
async fn proof_failures_are_invalid_dpop_proof() {
    let client = client();
    let layer = layer(&client);
    let expect = |response: Response<String>, description: &str| {
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{description}");
        assert_eq!(
            www_authenticate(&response),
            format!(
                r#"DPoP error="invalid_dpop_proof", error_description="{description}", algs="{ALL_ALGS}""#
            )
        );
    };
    // RFC 9449 section 7.1: a DPoP-bound token needs a proof.
    let response = send(
        &layer,
        request("GET", "/a", &[("authorization", "DPoP bound")]),
    )
    .await;
    expect(response, "Missing DPoP proof");
    // Section 4.3, check 1.
    let headers = client
        .headers("GET", "https://api.example.com/a", "bound")
        .unwrap();
    let response = send(
        &layer,
        request(
            "GET",
            "/a",
            &[
                ("authorization", &headers.authorization),
                ("dpop", &headers.dpop),
                ("dpop", &headers.dpop),
            ],
        ),
    )
    .await;
    expect(response, "More than one DPoP header");
    // Check 9: signed for another path, or for the server's internal
    // address.
    let response = send(
        &layer,
        dpop_request(&client, "https://api.example.com/b", "/a", "bound"),
    )
    .await;
    expect(response, "The DPoP proof htu does not match the request");
    let response = send(
        &layer,
        dpop_request(&client, "http://localhost:8080/a", "/a", "bound"),
    )
    .await;
    expect(response, "The DPoP proof htu does not match the request");
    // Check 8.
    let request = dpop_request(&client, "https://api.example.com/a", "/a", "bound");
    let (mut parts, body) = request.into_parts();
    parts.method = http::Method::DELETE;
    let response = send(&layer, http::Request::from_parts(parts, body)).await;
    expect(response, "The DPoP proof htm does not match the request");
    // Section 11.1.
    let request = dpop_request(&client, "https://api.example.com/a", "/a", "bound");
    let again = request
        .headers()
        .iter()
        .fold(http::Request::builder().uri("/a"), |b, (n, v)| {
            b.header(n, v)
        })
        .body(String::new())
        .unwrap();
    assert_eq!(send(&layer, request).await.status(), StatusCode::OK);
    expect(send(&layer, again).await, "The DPoP proof was already used");
}

#[tokio::test]
async fn dot_segments_cannot_leave_the_prefix() {
    // A proof for /admin would match /v1/../admin after normalization
    // (RFC 3986 section 6.2.2.3), while the inner service sees the path
    // as sent.
    let client = client();
    let layer = DpopLayer::new(
        Verifier::new(),
        tokens(&client),
        "https://api.example.com/v1",
    )
    .unwrap();
    for path in ["/../admin", "/%2e%2e/admin", "/x/../../admin"] {
        let response = send(
            &layer,
            dpop_request(&client, "https://api.example.com/admin", path, "bound"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        assert!(
            www_authenticate(&response).contains(r#"error="invalid_request""#),
            "{path}"
        );
    }
}

#[tokio::test]
async fn paths_as_http_stacks_deliver_them() {
    let client = client();
    let layer = layer(&client);
    // Raw UTF-8, which http::Uri and hyper pass through, is the URI of its
    // percent-encoded form (RFC 3987 section 3.1).
    let response = send(
        &layer,
        dpop_request(
            &client,
            "https://api.example.com/caf%C3%A9",
            "/caf\u{e9}",
            "bound",
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    // An absolute-form request target with a query and no path.
    let response = send(
        &layer,
        dpop_request(
            &client,
            "https://api.example.com/",
            "https://api.example.com?x=1",
            "bound",
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn the_external_url_and_its_path_prefix() {
    let client = client();
    let layer = DpopLayer::new(
        Verifier::new(),
        tokens(&client),
        "https://API.example.com:443/v1/",
    )
    .unwrap();
    let response = send(
        &layer,
        dpop_request(
            &client,
            "https://api.example.com/v1/items?page=2",
            "/items?page=2",
            "bound",
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    for url in [
        "api.example.com",
        "/v1",
        "https://api.example.com/v1?x=1",
        "https://api.example.com/#top",
        "https://user@api.example.com",
        "ftp://api.example.com",
    ] {
        assert!(
            matches!(
                DpopLayer::new(Verifier::new(), tokens(&client), url),
                Err(Error::InvalidUri)
            ),
            "{url}"
        );
    }
}

#[tokio::test]
async fn proxy_headers_count_only_when_trusted() {
    let client = client();
    let internal =
        DpopLayer::new(Verifier::new(), tokens(&client), "http://internal:8080").unwrap();
    let forwarded = internal
        .clone()
        .trust_proxy_headers(ProxyHeaders::Forwarded);
    let x_forwarded = internal
        .clone()
        .trust_proxy_headers(ProxyHeaders::XForwarded);
    let public = "https://public.example.com/a";
    let with = |uri: &str, headers: &[(&str, &[u8])]| {
        let mut request = dpop_request(&client, uri, "/a", "bound");
        for (name, value) in headers {
            request.headers_mut().append(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_bytes(value).unwrap(),
            );
        }
        request
    };
    let proxy_element: &[(&str, &[u8])] = &[(
        "forwarded",
        b"for=192.0.2.1;proto=https;host=public.example.com",
    )];
    let response = send(&internal, with(public, proxy_element)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        send(&forwarded, with(public, proxy_element)).await.status(),
        StatusCode::OK
    );
    // The last element is the nearest proxy's.
    let appended: &[(&str, &[u8])] = &[(
        "forwarded",
        b"host=evil.example;proto=http, for=192.0.2.1;host=\"public.example.com:443\";proto=https",
    )];
    assert_eq!(
        send(&forwarded, with(public, appended)).await.status(),
        StatusCode::OK
    );
    let x_headers: &[(&str, &[u8])] = &[
        ("x-forwarded-proto", b"https"),
        ("x-forwarded-host", b"evil.example, public.example.com"),
    ];
    assert_eq!(
        send(&x_forwarded, with(public, x_headers)).await.status(),
        StatusCode::OK
    );
    // With XForwardedProto the host and port stay the external URL's.
    let proto_only = internal
        .clone()
        .trust_proxy_headers(ProxyHeaders::XForwardedProto);
    let response = send(&proto_only, with("https://internal:8080/a", x_headers)).await;
    assert_eq!(response.status(), StatusCode::OK);

    // A client's own Forwarded with an open quote would swallow the proxy's
    // element if read leniently; here it is refused.
    let evil = "https://evil.example/a";
    let open_quote: &[(&str, &[u8])] = &[(
        "forwarded",
        b"host=evil.example;x=\", for=192.0.2.1;host=public.example.com;proto=https",
    )];
    let response = send(&forwarded, with(evil, open_quote)).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    // A byte outside visible ASCII does not fall back to X-Forwarded-Host.
    let obs_text: &[(&str, &[u8])] = &[
        ("forwarded", b"host=evil.example;x=\x80"),
        ("x-forwarded-host", b"evil.example"),
    ];
    let response = send(&forwarded, with(evil, obs_text)).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    // Each choice reads only its own headers: a client's Forwarded does not
    // override the proxy's X-Forwarded-*, and the other way round.
    let both: &[(&str, &[u8])] = &[
        ("forwarded", b"host=evil.example;proto=https"),
        ("x-forwarded-proto", b"https"),
        ("x-forwarded-host", b"public.example.com"),
    ];
    assert_eq!(
        send(&x_forwarded, with(evil, both)).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&x_forwarded, with(public, both)).await.status(),
        StatusCode::OK
    );
    let both: &[(&str, &[u8])] = &[
        ("forwarded", b"host=public.example.com;proto=https"),
        ("x-forwarded-host", b"evil.example"),
    ];
    assert_eq!(
        send(&forwarded, with(evil, both)).await.status(),
        StatusCode::UNAUTHORIZED
    );

    // A host that would change the URI, or another scheme, is refused.
    for headers in [
        &[(
            "forwarded",
            &b"proto=https;host=\"public.example.com/a\""[..],
        )][..],
        &[(
            "forwarded",
            &b"proto=https;host=\"evil@public.example.com\""[..],
        )][..],
        &[("forwarded", &b"proto=ftp;host=public.example.com"[..])][..],
    ] {
        let response = send(&forwarded, with(public, headers)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{headers:?}");
        assert!(www_authenticate(&response).contains("The request URI is not valid"));
    }
}

struct FailingStore;

impl ReplayStore for FailingStore {
    async fn insert(&self, _entry: ReplayEntry) -> Result<bool, BoxError> {
        Err("connection refused".into())
    }
}

#[tokio::test]
async fn a_failing_replay_store_is_unavailable() {
    let client = client();
    let verifier = Verifier::new().with_replay_store(FailingStore);
    let layer = DpopLayer::new(verifier, tokens(&client), EXTERNAL).unwrap();
    let response = send(
        &layer,
        dpop_request(&client, "https://api.example.com/a", "/a", "bound"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn a_dyn_validator_works() {
    let client = client();
    let validator: Arc<dyn DynTokenValidator<String>> = Arc::new(tokens(&client));
    let layer = DpopLayer::new(Verifier::new(), validator, EXTERNAL).unwrap();
    let response = send(
        &layer,
        dpop_request(&client, "https://api.example.com/a", "/a", "bound"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}

/// Takes `bound` tokens everywhere except under `/admin`, as a validator
/// that checks the audience a path expects would.
struct ByPath(Tokens);

impl TokenValidator for ByPath {
    type Principal = String;

    async fn validate(
        &self,
        access_token: &str,
        request: &Parts,
    ) -> Result<ValidToken<String>, TokenError> {
        if request.uri.path().starts_with("/admin") {
            return Err(TokenError::Invalid);
        }
        self.0.validate(access_token, request).await
    }
}

#[tokio::test]
async fn the_validator_sees_the_request() {
    let client = client();
    let layer = DpopLayer::new(Verifier::new(), ByPath(tokens(&client)), EXTERNAL).unwrap();
    let response = send(
        &layer,
        dpop_request(&client, "https://api.example.com/items", "/items", "bound"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = send(
        &layer,
        dpop_request(&client, "https://api.example.com/admin", "/admin", "bound"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(www_authenticate(&response).contains(r#"error="invalid_token""#));
}

#[tokio::test]
async fn authenticated_debug_hides_the_token() {
    let client = client();
    let service = layer(&client).layer(service_fn(|request: http::Request<String>| async move {
        let auth = request.extensions().get::<Authenticated<String>>().unwrap();
        Ok::<_, Infallible>(Response::new(format!("{auth:?}")))
    }));
    let response = service
        .oneshot(dpop_request(
            &client,
            "https://api.example.com/a",
            "/a",
            "bound",
        ))
        .await
        .unwrap();
    assert!(response.body().contains("alice"), "{}", response.body());
    assert!(
        !response.body().contains("\"bound\""),
        "{}",
        response.body()
    );
}

#[test]
fn the_service_can_be_shared_across_threads() {
    // axum's `Router::layer` asks for this.
    fn assert_shared<T: Clone + Send + Sync + 'static>(_: &T) {}
    let client = client();
    let service = layer(&client).layer(service_fn(resource));
    assert_shared(&service);
    let _ = SystemTime::now();
}
