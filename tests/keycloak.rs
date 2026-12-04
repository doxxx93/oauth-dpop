//! Interop with Keycloak, a DPoP authorization server and resource server
//! (officially supported since Keycloak 26.4). Ignored by default because it
//! needs a running Keycloak:
//!
//! ```sh
//! docker run --rm -d --name oauth-dpop-keycloak -p 8080:8080 \
//!   -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
//!   -v "$PWD/tests/keycloak:/opt/keycloak/data/import:ro" \
//!   quay.io/keycloak/keycloak:26.8.2 start-dev --import-realm
//! # wait until http://localhost:8080/realms/dpop answers, then:
//! cargo test --all-features --test keycloak -- --ignored
//! docker stop oauth-dpop-keycloak
//! ```
//!
//! `KEYCLOAK_URL` overrides `http://localhost:8080`. The realm in
//! `tests/keycloak/dpop-realm.json` has a public client, `dpop-public`, with
//! "Require DPoP bound tokens" on, and a user `alice` (password `alice`).
//! With the `tower` feature, a confidential client, `dpop-resource-server`,
//! introspects the tokens for `DpopLayer`; Keycloak 26.4 and later answer
//! `active` only to a client in the token's audience, so `dpop-public` has
//! an audience mapper that adds it.

#![cfg(feature = "oauth2")]

use base64ct::{Base64UrlUnpadded, Encoding};
use oauth_dpop::oauth2::{DpopHttpClient, is_dpop_bound};
use oauth_dpop::{DpopKey, ProtectedResourceAuth};
use oauth2::basic::{BasicClient, BasicErrorResponse, BasicTokenResponse};
use oauth2::url::{Url, form_urlencoded};
use oauth2::{
    AuthUrl, AuthorizationCode, ClientId, CsrfToken, EndpointNotSet, EndpointSet,
    PkceCodeChallenge, RedirectUrl, RequestTokenError, ResourceOwnerPassword,
    ResourceOwnerUsername, Scope, TokenResponse, TokenUrl,
};
use serde_json::Value;

const CLIENT_ID: &str = "dpop-public";
const REDIRECT_URI: &str = "http://127.0.0.1/callback";

type Client = BasicClient<EndpointSet, EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointSet>;

fn realm_url() -> String {
    let base = std::env::var("KEYCLOAK_URL").unwrap_or_else(|_| "http://localhost:8080".into());
    format!("{}/realms/dpop", base.trim_end_matches('/'))
}

fn userinfo_url() -> String {
    format!("{}/protocol/openid-connect/userinfo", realm_url())
}

fn oauth_client() -> Client {
    let oidc = format!("{}/protocol/openid-connect", realm_url());
    BasicClient::new(ClientId::new(CLIENT_ID.to_owned()))
        .set_auth_uri(AuthUrl::new(format!("{oidc}/auth")).unwrap())
        .set_token_uri(TokenUrl::new(format!("{oidc}/token")).unwrap())
        .set_redirect_uri(RedirectUrl::new(REDIRECT_URI.to_owned()).unwrap())
}

fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// The claims of a JWT, without checking the signature.
fn jwt_claims(jwt: &str) -> Value {
    let part = jwt.split('.').nth(1).expect("a JWT");
    serde_json::from_slice(&Base64UrlUnpadded::decode_vec(part).unwrap()).unwrap()
}

async fn password_grant(http: &DpopHttpClient<reqwest::Client>) -> BasicTokenResponse {
    oauth_client()
        .exchange_password(
            &ResourceOwnerUsername::new("alice".to_owned()),
            &ResourceOwnerPassword::new("alice".to_owned()),
        )
        .add_scope(Scope::new("openid".to_owned()))
        .request_async(http)
        .await
        .expect("token response")
}

/// Asserts that the access token is DPoP-bound to `key` (RFC 9449 sections
/// 5 and 6.1).
fn assert_bound(token: &BasicTokenResponse, key: &DpopKey) {
    assert!(is_dpop_bound(token), "token_type {:?}", token.token_type());
    let claims = jwt_claims(token.access_token().secret());
    assert_eq!(claims["cnf"]["jkt"], key.jkt(), "cnf.jkt in {claims}");
}

/// A response from the userinfo endpoint.
struct Reply {
    status: u16,
    www_authenticate: Vec<String>,
    body: String,
}

/// A userinfo request through `ProtectedResourceAuth`, retried once on a nonce
/// challenge.
async fn userinfo(auth: &ProtectedResourceAuth, access_token: &str) -> Reply {
    let http = http();
    let url = userinfo_url();
    let mut retried = false;
    loop {
        let headers = auth.headers("GET", &url, access_token).unwrap();
        let response = http
            .get(&url)
            .header("Authorization", headers.authorization)
            .header("DPoP", headers.dpop)
            .send()
            .await
            .unwrap();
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
        let retry = auth.observe_response(&url, status, &www_authenticate, nonce.as_deref());
        let body = response.text().await.unwrap();
        if retry && !retried {
            retried = true;
            continue;
        }
        return Reply {
            status,
            www_authenticate,
            body,
        };
    }
}

/// Asserts that a token request failed with the OAuth error `code` and a
/// description that mentions `about` (descriptions are Keycloak's own words,
/// so only a fragment is checked).
fn assert_refused<T: std::fmt::Debug>(
    result: Result<T, RequestTokenError<impl std::error::Error, BasicErrorResponse>>,
    code: &str,
    about: &str,
) {
    match result {
        Err(RequestTokenError::ServerResponse(error)) => {
            assert_eq!(error.error().as_ref(), code, "{error:?}");
            let description = error.error_description().cloned().unwrap_or_default();
            assert!(description.contains(about), "{error:?}");
        }
        other => panic!("expected {code}, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "needs Keycloak; see the module docs"]
async fn token_request_refresh_and_resource_request() {
    let key = DpopKey::generate().unwrap();
    let http = DpopHttpClient::new(http(), key.clone());

    // Token request (RFC 9449 section 5).
    let token = password_grant(&http).await;
    assert_bound(&token, &key);

    // Protected resource request (RFC 9449 section 7).
    let auth = ProtectedResourceAuth::new(key.clone());
    let reply = userinfo(&auth, token.access_token().secret()).await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    let claims: Value = serde_json::from_str(&reply.body).unwrap();
    assert_eq!(claims["preferred_username"], "alice");

    // Refresh (RFC 9449 section 5, figure 7). The refresh token of a public
    // client is bound to the key too.
    let refresh_token = token.refresh_token().expect("a refresh token");
    let refreshed = oauth_client()
        .exchange_refresh_token(refresh_token)
        .request_async(&http)
        .await
        .expect("refreshed token response");
    assert_bound(&refreshed, &key);
    let reply = userinfo(&auth, refreshed.access_token().secret()).await;
    assert_eq!(reply.status, 200, "{}", reply.body);
}

#[tokio::test]
#[ignore = "needs Keycloak; see the module docs"]
async fn keycloak_enforces_the_binding() {
    let key = DpopKey::generate().unwrap();
    let token = password_grant(&DpopHttpClient::new(http(), key.clone())).await;
    let access_token = token.access_token().secret();

    // A token request without a proof is refused, so the client really
    // requires DPoP.
    let without_proof = oauth_client()
        .exchange_password(
            &ResourceOwnerUsername::new("alice".to_owned()),
            &ResourceOwnerPassword::new("alice".to_owned()),
        )
        .request_async(&http())
        .await;
    assert_refused(without_proof, "invalid_request", "DPoP proof is missing");

    // RFC 9449 section 7.2: the DPoP-bound token sent as a bearer token.
    let response = http()
        .get(userinfo_url())
        .header("Authorization", format!("Bearer {access_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 401);
    let challenge = response.headers()["WWW-Authenticate"].to_str().unwrap();
    assert!(challenge.contains("invalid_token"), "{challenge}");

    // A proof from another key (RFC 9449 section 4.3, check 12).
    let other = ProtectedResourceAuth::new(DpopKey::generate().unwrap());
    let reply = userinfo(&other, access_token).await;
    assert_eq!(reply.status, 401, "{}", reply.body);
    let challenge = reply.www_authenticate.join(", ");
    assert!(
        challenge.starts_with("DPoP ") && challenge.contains("invalid_token"),
        "{challenge}"
    );

    // The refresh token is bound to the key as well (RFC 9449 section 5).
    let other_http = DpopHttpClient::new(http(), DpopKey::generate().unwrap());
    let refreshed = oauth_client()
        .exchange_refresh_token(token.refresh_token().unwrap())
        .request_async(&other_http)
        .await;
    assert_refused(refreshed, "invalid_grant", "DPoP");
}

/// Logs `alice` in through Keycloak's login form and returns the
/// authorization code from the redirect.
async fn authorization_code(auth_url: Url) -> String {
    let http = http();
    let page = http.get(auth_url).send().await.unwrap();
    assert_eq!(page.status().as_u16(), 200, "login page");
    let cookies: Vec<String> = page
        .headers()
        .get_all("Set-Cookie")
        .iter()
        .filter_map(|v| v.to_str().ok()?.split(';').next().map(str::to_owned))
        .collect();
    let html = page.text().await.unwrap();
    let form = &html[html.find("id=\"kc-form-login\"").expect("login form")..];
    let action = form
        .split("action=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("form action")
        .replace("&amp;", "&");

    let body = form_urlencoded::Serializer::new(String::new())
        .append_pair("username", "alice")
        .append_pair("password", "alice")
        .finish();
    let redirect = http
        .post(action)
        .header("Cookie", cookies.join("; "))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(redirect.status().as_u16(), 302, "login redirect");
    let location = redirect.headers()["Location"].to_str().unwrap();
    let location = Url::parse(location).unwrap();
    location
        .query_pairs()
        .find(|(name, _)| name == "code")
        .map(|(_, code)| code.into_owned())
        .unwrap_or_else(|| panic!("no code in {location}"))
}

#[tokio::test]
#[ignore = "needs Keycloak; see the module docs"]
async fn authorization_code_with_dpop_jkt() {
    let key = DpopKey::generate().unwrap();

    // RFC 9449 section 10: bind the code to the key with dpop_jkt.
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let (auth_url, _state) = oauth_client()
        .authorize_url(CsrfToken::new_random)
        .add_scope(Scope::new("openid".to_owned()))
        .set_pkce_challenge(challenge)
        .add_extra_param("dpop_jkt", key.jkt())
        .url();
    let code = authorization_code(auth_url).await;

    let token = oauth_client()
        .exchange_code(AuthorizationCode::new(code))
        .set_pkce_verifier(verifier)
        .request_async(&DpopHttpClient::new(http(), key.clone()))
        .await
        .expect("token response");
    assert_bound(&token, &key);
}

#[tokio::test]
#[ignore = "needs Keycloak; see the module docs"]
async fn dpop_jkt_rejects_another_key() {
    let key = DpopKey::generate().unwrap();
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let (auth_url, _state) = oauth_client()
        .authorize_url(CsrfToken::new_random)
        .set_pkce_challenge(challenge)
        .add_extra_param("dpop_jkt", key.jkt())
        .url();
    let code = authorization_code(auth_url).await;

    // RFC 9449 section 10: the server "MUST reject the request" when the
    // proof's key does not match dpop_jkt.
    let other = DpopHttpClient::new(http(), DpopKey::generate().unwrap());
    let result = oauth_client()
        .exchange_code(AuthorizationCode::new(code))
        .set_pkce_verifier(verifier)
        .request_async(&other)
        .await;
    assert_refused(result, "invalid_request", "dpop_jkt");
}

/// The resource server side: Keycloak issues the token, and `DpopLayer`
/// checks it with a `TokenValidator` that asks Keycloak's introspection
/// endpoint (RFC 7662) whether the token is active and which key it is
/// bound to (`cnf.jkt`, RFC 9449 section 6.2). The realm's confidential
/// client `dpop-resource-server` makes the introspection requests.
#[cfg(feature = "tower")]
mod resource_server {
    use std::convert::Infallible;

    use http::request::Parts;
    use oauth_dpop::tower::{Authenticated, DpopLayer, TokenError, TokenValidator, ValidToken};
    use oauth_dpop::verifier::Verifier;
    use tower::{Layer, ServiceExt, service_fn};

    use super::*;

    struct Introspection;

    impl TokenValidator for Introspection {
        /// `preferred_username`.
        type Principal = String;

        async fn validate(
            &self,
            access_token: &str,
            _: &Parts,
        ) -> Result<ValidToken<String>, TokenError> {
            let body = form_urlencoded::Serializer::new(String::new())
                .append_pair("token", access_token)
                .finish();
            let response = http()
                .post(format!(
                    "{}/protocol/openid-connect/token/introspect",
                    realm_url()
                ))
                .basic_auth("dpop-resource-server", Some("resource-server-secret"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(body)
                .send()
                .await
                .map_err(|e| TokenError::Unavailable(e.into()))?;
            let text = response
                .text()
                .await
                .map_err(|e| TokenError::Unavailable(e.into()))?;
            let claims: Value =
                serde_json::from_str(&text).map_err(|e| TokenError::Unavailable(e.into()))?;
            if claims["active"] != true {
                return Err(TokenError::Invalid);
            }
            let user = claims["preferred_username"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            // A token bound some other way (`cnf.x5t#S256`) is not a
            // bearer token either.
            match claims.get("cnf") {
                None => Ok(ValidToken::unbound(user)),
                Some(cnf) => match cnf["jkt"].as_str() {
                    Some(jkt) => Ok(ValidToken::bound(user, jkt)),
                    None => Err(TokenError::Invalid),
                },
            }
        }
    }

    async fn resource(
        request: ::http::Request<String>,
    ) -> Result<::http::Response<String>, Infallible> {
        let auth = request
            .extensions()
            .get::<Authenticated<String>>()
            .expect("the layer adds Authenticated");
        Ok(::http::Response::new(format!(
            "{} {}",
            auth.principal(),
            auth.jkt().unwrap_or("bearer")
        )))
    }

    fn request(authorization: &str, dpop: Option<&str>) -> ::http::Request<String> {
        let mut builder = ::http::Request::get("/api").header("Authorization", authorization);
        if let Some(dpop) = dpop {
            builder = builder.header("DPoP", dpop);
        }
        builder.body(String::new()).unwrap()
    }

    fn www_authenticate(response: &::http::Response<String>) -> &str {
        response.headers()["www-authenticate"].to_str().unwrap()
    }

    #[tokio::test]
    #[ignore = "needs Keycloak; see the module docs"]
    async fn dpop_layer_accepts_keycloak_tokens_and_enforces_the_binding() {
        let key = DpopKey::generate().unwrap();
        let token = password_grant(&DpopHttpClient::new(http(), key.clone())).await;
        assert_bound(&token, &key);
        let access_token = token.access_token().secret();
        let uri = "https://rs.example.com/api";
        let service = DpopLayer::new(Verifier::new(), Introspection, "https://rs.example.com")
            .unwrap()
            .accept_bearer()
            .layer(service_fn(resource));

        // The token and a proof from its key: through, with Keycloak's
        // user and the key (RFC 9449 section 7.1).
        let auth = ProtectedResourceAuth::new(key.clone());
        let headers = auth.headers("GET", uri, access_token).unwrap();
        let response = service
            .clone()
            .oneshot(request(&headers.authorization, Some(&headers.dpop)))
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{response:?}");
        assert_eq!(response.body(), &format!("alice {}", key.jkt()));

        // The same token as Bearer (section 7.2).
        let response = service
            .clone()
            .oneshot(request(&format!("Bearer {access_token}"), None))
            .await
            .unwrap();
        assert_eq!(response.status(), 401);
        assert!(
            www_authenticate(&response).starts_with(r#"Bearer error="invalid_token""#),
            "{response:?}"
        );

        // A proof from another key (figure 16).
        let thief = ProtectedResourceAuth::new(DpopKey::generate().unwrap());
        let headers = thief.headers("GET", uri, access_token).unwrap();
        let response = service
            .clone()
            .oneshot(request(&headers.authorization, Some(&headers.dpop)))
            .await
            .unwrap();
        assert_eq!(response.status(), 401);
        assert!(
            www_authenticate(&response).contains(
                r#"DPoP error="invalid_token", error_description="Invalid DPoP key binding""#
            ),
            "{response:?}"
        );

        // A token Keycloak does not know.
        let headers = auth.headers("GET", uri, "not-a-token").unwrap();
        let response = service
            .oneshot(request(&headers.authorization, Some(&headers.dpop)))
            .await
            .unwrap();
        assert_eq!(response.status(), 401);
        assert!(
            www_authenticate(&response).contains(r#"error_description="Invalid token""#),
            "{response:?}"
        );
    }
}
