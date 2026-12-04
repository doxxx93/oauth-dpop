use std::fmt;

use crate::nonce::NonceCache;
use crate::{DpopKey, Error, syntax};

/// Authorization for requests to DPoP-protected resources (RFC 9449
/// section 7): the `Authorization` and `DPoP` headers for each request,
/// and the nonces resource servers hand out (RFC 9449 section 9).
///
/// It works with any HTTP client: [`ProtectedResourceAuth::headers`] returns header
/// values as strings, and [`ProtectedResourceAuth::observe_response`] reads the
/// status and headers of each response. When it returns `true`, send the
/// request again with new headers, once.
///
/// It is `Send + Sync`; share one per key, for example behind an `Arc`, so
/// nonces carry over between requests.
///
/// ```no_run
/// use oauth_dpop::{DpopKey, ProtectedResourceAuth};
///
/// async fn get(
///     http: &reqwest::Client,
///     auth: &ProtectedResourceAuth,
///     url: &str,
///     access_token: &str,
/// ) -> Result<reqwest::Response, Box<dyn std::error::Error>> {
///     let mut retried = false;
///     loop {
///         let headers = auth.headers("GET", url, access_token)?;
///         let response = http
///             .get(url)
///             .header("Authorization", headers.authorization)
///             .header("DPoP", headers.dpop)
///             .send()
///             .await?;
///         let www_authenticate = response
///             .headers()
///             .get_all("WWW-Authenticate")
///             .iter()
///             .filter_map(|value| value.to_str().ok());
///         let nonce = response
///             .headers()
///             .get("DPoP-Nonce")
///             .and_then(|value| value.to_str().ok());
///         let retry =
///             auth.observe_response(url, response.status().as_u16(), www_authenticate, nonce);
///         if retry && !retried {
///             retried = true;
///             continue;
///         }
///         return Ok(response);
///     }
/// }
/// ```
#[derive(Debug)]
pub struct ProtectedResourceAuth {
    key: DpopKey,
    nonces: NonceCache,
}

impl ProtectedResourceAuth {
    /// Authorization with proofs signed by `key`, which must be the key the
    /// access tokens are bound to.
    pub fn new(key: DpopKey) -> Self {
        Self {
            key,
            nonces: NonceCache::default(),
        }
    }

    /// The key proofs are signed with.
    pub fn key(&self) -> &DpopKey {
        &self.key
    }

    /// The headers for one request to a protected resource: `Authorization:
    /// DPoP <access token>` (RFC 9449 section 7.1) and a new proof with
    /// `ath` and the server's latest nonce, if it sent one (RFC 9449
    /// sections 4.2 and 9).
    ///
    /// Call it for every request, retries included: each proof is single
    /// use (RFC 9449 section 7.3).
    pub fn headers(
        &self,
        method: &str,
        uri: &str,
        access_token: &str,
    ) -> Result<ResourceHeaders, Error> {
        if !syntax::is_token68(access_token) {
            return Err(Error::InvalidAccessToken);
        }
        let nonce = self.nonces.get(uri);
        let dpop = self
            .key
            .proof(method, uri, Some(access_token), nonce.as_deref())?;
        Ok(ResourceHeaders {
            authorization: format!("DPoP {access_token}"),
            dpop,
        })
    }

    /// Takes in the response to a request made with
    /// [`ProtectedResourceAuth::headers`]; call it for every response.
    ///
    /// - `uri` is the request URI.
    /// - `status` is the response status code.
    /// - `www_authenticate` holds every `WWW-Authenticate` header value.
    /// - `dpop_nonce` is the `DPoP-Nonce` header value, if any.
    ///
    /// The nonce is kept for the next request to the same server. Returns
    /// `true` when the server asked for a nonce: `401` with
    /// `WWW-Authenticate: DPoP error="use_dpop_nonce"` and a `DPoP-Nonce`
    /// (RFC 9449 section 9, figure 24). Then send the request once more,
    /// with new headers.
    #[must_use = "a `true` result means the request should be sent again"]
    pub fn observe_response<I, S>(
        &self,
        uri: &str,
        status: u16,
        www_authenticate: I,
        dpop_nonce: Option<&str>,
    ) -> bool
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.nonces
            .observe_resource_response(uri, status, www_authenticate, dpop_nonce)
    }
}

/// The header values for one request to a protected resource, from
/// [`ProtectedResourceAuth::headers`].
#[derive(Clone)]
#[non_exhaustive]
pub struct ResourceHeaders {
    /// The `Authorization` header value: `DPoP <access token>`.
    pub authorization: String,
    /// The `DPoP` header value: the proof.
    pub dpop: String,
}

impl fmt::Debug for ResourceHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Keep the access token out of logs.
        f.debug_struct("ResourceHeaders")
            .field("authorization", &"DPoP <redacted>")
            .field("dpop", &self.dpop)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use serde_json::Value;

    use super::*;

    const URI: &str = "https://resource.example.org/protectedresource";
    const TOKEN: &str = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU";

    fn claims(proof: &str) -> Value {
        let part = proof.split('.').nth(1).unwrap();
        serde_json::from_slice(&Base64UrlUnpadded::decode_vec(part).unwrap()).unwrap()
    }

    #[test]
    fn headers_match_figure_13() {
        let auth = ProtectedResourceAuth::new(DpopKey::generate().unwrap());
        let headers = auth.headers("GET", URI, TOKEN).unwrap();
        // RFC 9449 figure 13.
        assert_eq!(
            headers.authorization,
            "DPoP Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"
        );
        let claims = claims(&headers.dpop);
        assert_eq!(claims["htm"], "GET");
        assert_eq!(claims["htu"], URI);
        assert_eq!(claims["ath"], "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo");
        assert!(claims.get("nonce").is_none());
    }

    #[test]
    fn nonce_challenge_then_retry_with_the_nonce() {
        let auth = ProtectedResourceAuth::new(DpopKey::generate().unwrap());
        let first = auth.headers("GET", URI, TOKEN).unwrap();
        // RFC 9449 figure 24.
        let retry = auth.observe_response(
            URI,
            401,
            [r#"DPoP error="use_dpop_nonce", error_description="Resource server requires nonce in DPoP proof""#],
            Some("eyJ7S_zG.eyJH0-Z.HX4w-7v"),
        );
        assert!(retry);
        let second = auth.headers("GET", URI, TOKEN).unwrap();
        assert_eq!(claims(&second.dpop)["nonce"], "eyJ7S_zG.eyJH0-Z.HX4w-7v");
        assert_ne!(claims(&first.dpop)["jti"], claims(&second.dpop)["jti"]);
    }

    #[test]
    fn rotated_nonce_on_success_is_used_next() {
        // RFC 9449 section 9 points to section 8.2: a nonce in a successful
        // response is used from the next request on.
        let auth = ProtectedResourceAuth::new(DpopKey::generate().unwrap());
        let none: [&str; 0] = [];
        assert!(!auth.observe_response(URI, 200, none, Some("next-nonce")));
        let headers = auth.headers("GET", URI, TOKEN).unwrap();
        assert_eq!(claims(&headers.dpop)["nonce"], "next-nonce");
    }

    #[test]
    fn rejects_an_access_token_that_is_not_token68() {
        let auth = ProtectedResourceAuth::new(DpopKey::generate().unwrap());
        assert!(matches!(
            auth.headers("GET", URI, "a b"),
            Err(Error::InvalidAccessToken)
        ));
        assert!(matches!(
            auth.headers("GET", URI, "a\r\nX: y"),
            Err(Error::InvalidAccessToken)
        ));
    }

    #[test]
    fn refuses_a_uri_that_http_clients_read_differently() {
        // reqwest's WHATWG parser sends this to evil.example; a nonce from
        // good.example must not go there (RFC 9449 section 9).
        let auth = ProtectedResourceAuth::new(DpopKey::generate().unwrap());
        assert!(!auth.observe_response(
            r"https://evil.example\@good.example/api",
            200,
            [""; 0],
            Some("evil-nonce"),
        ));
        assert!(matches!(
            auth.headers("GET", r"https://evil.example\@good.example/api", TOKEN),
            Err(Error::InvalidUri)
        ));
        assert!(auth.nonces.get("https://good.example/api").is_none());
    }

    #[test]
    fn debug_redacts_the_access_token() {
        let auth = ProtectedResourceAuth::new(DpopKey::generate().unwrap());
        let headers = auth.headers("GET", URI, TOKEN).unwrap();
        assert!(!format!("{headers:?}").contains(TOKEN));
    }
}
