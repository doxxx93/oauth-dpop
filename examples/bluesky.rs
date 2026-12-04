//! Logs in to Bluesky (or any AT Protocol PDS) with OAuth and DPoP, then
//! calls `com.atproto.server.getSession` on the account's PDS.
//!
//! ```text
//! cargo run --example bluesky --features oauth2 -- alice.bsky.social
//! ```
//!
//! It is an AT Protocol "localhost" development client, so there is no
//! client metadata to host: it opens a callback server on 127.0.0.1 and
//! prints the authorization URL to open in a browser. Each request to the
//! authorization server and the PDS is printed with its status, so the
//! `use_dpop_nonce` retries (RFC 9449 sections 8 and 9) show up.
//!
//! The steps follow <https://atproto.com/specs/oauth>: resolve the handle
//! to a DID and the DID to its PDS, find the PDS's authorization server,
//! send a pushed authorization request with DPoP, exchange the code, and
//! check `iss`, `sub` and `scope`.

use std::borrow::Cow;
use std::error::Error;

use oauth_dpop::oauth2::{DpopHttpClient, is_dpop_bound};
use oauth_dpop::{DpopKey, ProtectedResourceAuth};
use oauth2::basic::{
    BasicErrorResponse, BasicRevocationErrorResponse, BasicTokenIntrospectionResponse,
    BasicTokenType,
};
use oauth2::http::{self, header};
use oauth2::url::{Url, form_urlencoded};
use oauth2::{
    AsyncHttpClient, AuthorizationCode, ClientId, CsrfToken, ExtraTokenFields, HttpRequest,
    PkceCodeChallenge, RedirectUrl, StandardRevocableToken, StandardTokenResponse, TokenResponse,
    TokenUrl,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// `atproto` alone is enough to read the session.
const SCOPE: &str = "atproto";

/// The atproto token response names the account's DID in `sub`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AtprotoFields {
    sub: String,
}

impl ExtraTokenFields for AtprotoFields {}

type AtprotoClient = oauth2::Client<
    BasicErrorResponse,
    StandardTokenResponse<AtprotoFields, BasicTokenType>,
    BasicTokenIntrospectionResponse,
    StandardRevocableToken,
    BasicRevocationErrorResponse,
>;

#[tokio::main]
async fn main() -> Result<()> {
    let mut handle = std::env::args()
        .nth(1)
        .ok_or("usage: cargo run --example bluesky --features oauth2 -- <handle>")?
        .to_ascii_lowercase();
    if !handle
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(format!("{handle} is not a handle").into());
    }
    if !handle.contains('.') {
        // As the Bluesky app does for a bare name.
        handle.push_str(".bsky.social");
    }
    let web = reqwest::Client::builder()
        // oauth2 asks for no redirects on token requests.
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    // Handle to DID to PDS. The DID document must claim the handle back.
    let did = resolve_handle(&web, &handle).await?;
    let document = get_json(&web, &did_document_url(&did)?).await?;
    let at_uri = format!("at://{handle}");
    let claimed = document["alsoKnownAs"]
        .as_array()
        .is_some_and(|names| names.iter().any(|name| name.as_str() == Some(&at_uri)));
    if !claimed {
        return Err(format!("the DID document of {did} does not claim {handle}").into());
    }
    let pds = pds_endpoint(&document).ok_or("no #atproto_pds service in the DID document")?;
    println!("{handle} is {did} on {pds}");

    // PDS to authorization server.
    let resource = get_json(&web, &format!("{pds}/.well-known/oauth-protected-resource")).await?;
    let issuer = resource["authorization_servers"][0]
        .as_str()
        .ok_or("no authorization server for the PDS")?
        .to_owned();
    let metadata = get_json(
        &web,
        &format!("{issuer}/.well-known/oauth-authorization-server"),
    )
    .await?;
    if metadata["issuer"].as_str() != Some(&issuer) {
        return Err("the authorization server metadata names another issuer".into());
    }
    let supports_es256 = metadata["dpop_signing_alg_values_supported"]
        .as_array()
        .is_some_and(|algs| algs.iter().any(|alg| alg == "ES256"));
    if !supports_es256 {
        return Err("the authorization server does not accept ES256 DPoP proofs".into());
    }
    let par_endpoint = str_field(&metadata, "pushed_authorization_request_endpoint")?;
    let authorization_endpoint = str_field(&metadata, "authorization_endpoint")?;
    let token_endpoint = str_field(&metadata, "token_endpoint")?;
    println!("authorization server {issuer}");

    // A localhost client: the client ID carries the redirect URI and scope,
    // and the redirect URI's port is not matched.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let redirect_uri = format!(
        "http://127.0.0.1:{}/callback",
        listener.local_addr()?.port()
    );
    let client_id = format!(
        "http://localhost?{}",
        form_urlencoded::Serializer::new(String::new())
            .append_pair("redirect_uri", "http://127.0.0.1/callback")
            .append_pair("scope", SCOPE)
            .finish()
    );

    // Requests to the authorization server go through `DpopHttpClient`,
    // here around a closure that prints each request's status.
    let key = DpopKey::generate()?;
    let logged = |request: HttpRequest| {
        let line = format!("{} {}", request.method(), request.uri());
        let response = web.call(request);
        async move {
            let response = response.await;
            match &response {
                Ok(response) => println!("  {line} -> {}", response.status()),
                Err(error) => println!("  {line} -> {error}"),
            }
            response
        }
    };
    let dpop = DpopHttpClient::new(logged, key.clone());

    // Pushed authorization request (RFC 9126), with a DPoP proof.
    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let state = CsrfToken::new_random();
    let form = form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", &client_id)
        .append_pair("response_type", "code")
        .append_pair("code_challenge", pkce_challenge.as_str())
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", state.secret())
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("scope", SCOPE)
        .append_pair("login_hint", &handle)
        .finish();
    let request = http::Request::post(par_endpoint)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .body(form.into_bytes())?;
    let response = dpop.call(request).await?;
    let body: Value = serde_json::from_slice(response.body())?;
    if !response.status().is_success() {
        return Err(format!("pushed authorization request failed: {body}").into());
    }
    let request_uri = str_field(&body, "request_uri")?;

    let mut authorize = Url::parse(authorization_endpoint)?;
    authorize
        .query_pairs_mut()
        .append_pair("client_id", &client_id)
        .append_pair("request_uri", request_uri);
    println!("\nOpen this URL in a browser and approve:\n\n  {authorize}\n");

    let callback = wait_for_callback(&listener).await?;
    let param = |name: &str| {
        callback
            .query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    };
    if let Some(error) = param("error") {
        let description = param("error_description").unwrap_or_default();
        return Err(format!("authorization failed: {error}: {description}").into());
    }
    if param("state").as_deref() != Some(state.secret().as_str()) {
        return Err("the callback's state does not match".into());
    }
    if param("iss").as_deref() != Some(&issuer) {
        return Err("the callback's iss is not the authorization server".into());
    }
    let code = param("code").ok_or("no code in the callback")?;

    // Token request through oauth2, signed by `DpopHttpClient`.
    let token = AtprotoClient::new(ClientId::new(client_id))
        .set_token_uri(TokenUrl::new(token_endpoint.to_owned())?)
        .exchange_code(AuthorizationCode::new(code))
        .set_pkce_verifier(pkce_verifier)
        .set_redirect_uri(Cow::Owned(RedirectUrl::new(redirect_uri)?))
        .request_async(&dpop)
        .await?;
    if !is_dpop_bound(&token) {
        return Err("the access token is not DPoP-bound".into());
    }
    if token.extra_fields().sub != did {
        return Err("the token is for another account".into());
    }
    let scopes: Vec<&str> = token
        .scopes()
        .map(|scopes| scopes.iter().map(|scope| scope.as_str()).collect())
        .unwrap_or_default();
    if !scopes.contains(&"atproto") {
        return Err("the token's scope lacks atproto".into());
    }
    println!(
        "DPoP-bound token for {did}, scope {scopes:?}, expires in {:?}",
        token.expires_in()
    );

    // A request to the PDS with the token and a proof for that request.
    let auth = ProtectedResourceAuth::new(key);
    let url = format!("{pds}/xrpc/com.atproto.server.getSession");
    let session = get_protected(&web, &auth, &url, token.access_token().secret()).await?;
    println!(
        "getSession: handle {}, did {}",
        session["handle"], session["did"]
    );
    Ok(())
}

/// GET with `Authorization: DPoP` and a proof, sent once more if the PDS
/// asks for a nonce (RFC 9449 section 9).
async fn get_protected(
    web: &reqwest::Client,
    auth: &ProtectedResourceAuth,
    url: &str,
    access_token: &str,
) -> Result<Value> {
    let mut retried = false;
    loop {
        let headers = auth.headers("GET", url, access_token)?;
        let response = web
            .get(url)
            .header(header::AUTHORIZATION, headers.authorization)
            .header("DPoP", headers.dpop)
            .send()
            .await?;
        let status = response.status();
        println!("  GET {url} -> {status}");
        let www_authenticate: Vec<String> = response
            .headers()
            .get_all(header::WWW_AUTHENTICATE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .map(str::to_owned)
            .collect();
        let nonce = response
            .headers()
            .get("DPoP-Nonce")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let retry =
            auth.observe_response(url, status.as_u16(), &www_authenticate, nonce.as_deref());
        let body = response.text().await?;
        if retry && !retried {
            retried = true;
            continue;
        }
        if !status.is_success() {
            return Err(format!(
                "{status}, WWW-Authenticate {www_authenticate:?}, DPoP-Nonce {nonce:?}: {body}"
            )
            .into());
        }
        return Ok(serde_json::from_str(&body)?);
    }
}

/// The DID for `handle`: from `https://<handle>/.well-known/atproto-did`,
/// or from a public resolver for handles that only have a DNS record. The
/// caller checks the DID document either way.
async fn resolve_handle(web: &reqwest::Client, handle: &str) -> Result<String> {
    let well_known = format!("https://{handle}/.well-known/atproto-did");
    if let Ok(response) = web.get(well_known).send().await
        && response.status().is_success()
    {
        let did = response.text().await?.trim().to_owned();
        if did.starts_with("did:") {
            return Ok(did);
        }
    }
    let mut url =
        Url::parse("https://public.api.bsky.app/xrpc/com.atproto.identity.resolveHandle")?;
    url.query_pairs_mut().append_pair("handle", handle);
    let value = get_json(web, url.as_str()).await?;
    Ok(str_field(&value, "did")?.to_owned())
}

fn did_document_url(did: &str) -> Result<String> {
    if did.starts_with("did:plc:") {
        Ok(format!("https://plc.directory/{did}"))
    } else if let Some(host) = did.strip_prefix("did:web:") {
        Ok(format!("https://{host}/.well-known/did.json"))
    } else {
        Err(format!("unsupported DID method: {did}").into())
    }
}

fn pds_endpoint(document: &Value) -> Option<String> {
    let service = document["service"].as_array()?.iter().find(|service| {
        service["id"]
            .as_str()
            .is_some_and(|id| id.ends_with("#atproto_pds"))
            && service["type"] == "AtprotoPersonalDataServer"
    })?;
    let endpoint = service["serviceEndpoint"].as_str()?;
    Some(endpoint.trim_end_matches('/').to_owned())
}

async fn get_json(web: &reqwest::Client, url: &str) -> Result<Value> {
    let response = web
        .get(url)
        .header(header::ACCEPT, "application/json")
        .send()
        .await?;
    let status = response.status();
    let body = response.text().await?;
    if !status.is_success() {
        return Err(format!("GET {url}: {status}: {body}").into());
    }
    Ok(serde_json::from_str(&body)?)
}

fn str_field<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value[name]
        .as_str()
        .ok_or_else(|| format!("no {name} in {value}").into())
}

/// Waits for the browser to come back to `/callback` and returns that URL.
async fn wait_for_callback(listener: &TcpListener) -> Result<Url> {
    loop {
        let (mut stream, _) = listener.accept().await?;
        let mut head = vec![0; 8192];
        let mut read = 0;
        while read < head.len() && !head[..read].windows(4).any(|w| w == b"\r\n\r\n") {
            let n = stream.read(&mut head[read..]).await?;
            if n == 0 {
                break;
            }
            read += n;
        }
        let head = String::from_utf8_lossy(&head[..read]);
        let target = head.split_whitespace().nth(1).unwrap_or("/");
        let url = Url::parse("http://127.0.0.1/")?.join(target)?;
        let done = url.path() == "/callback";
        let (status, body) = if done {
            ("200 OK", "Signed in. You can close this tab.")
        } else {
            ("404 Not Found", "Not found.")
        };
        let reply = format!(
            "HTTP/1.1 {status}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(reply.as_bytes()).await?;
        if done {
            return Ok(url);
        }
    }
}
