use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use crate::syntax;

/// The latest `DPoP-Nonce` of each server, keyed by origin.
///
/// RFC 9449 section 8: "clients need to keep only one nonce value", and
/// section 9: a nonce "should be used only at the issuing server".
#[derive(Debug, Default)]
pub(crate) struct NonceCache {
    nonces: Mutex<HashMap<String, String>>,
}

impl NonceCache {
    /// The nonce to put in the next proof for `uri`, if its server sent one.
    pub(crate) fn get(&self, uri: &str) -> Option<String> {
        let origin = syntax::origin(uri)?;
        self.lock().get(&origin).cloned()
    }

    /// Remembers `nonce` for the server of `uri`. A value that is not a
    /// nonce (RFC 9449 section 8.1) is ignored. Returns whether it was
    /// stored.
    pub(crate) fn store(&self, uri: &str, nonce: &str) -> bool {
        let Some(origin) = syntax::origin(uri) else {
            return false;
        };
        if !syntax::is_nonce(nonce) {
            return false;
        }
        self.lock().insert(origin, nonce.to_owned());
        true
    }

    /// Takes in a response from an authorization server: stores its
    /// `DPoP-Nonce`, if any, and returns `true` when the response asks for
    /// the request to be repeated with that nonce.
    ///
    /// RFC 9449 section 8: the server answers `400` with the error
    /// `use_dpop_nonce` and a `DPoP-Nonce` header, and "the client will
    /// typically retry the request with the new nonce value". Section 8.2: a
    /// nonce in any other response, `200` included, is used from the next
    /// request on.
    pub(crate) fn observe_token_response(
        &self,
        uri: &str,
        status: u16,
        body: &[u8],
        dpop_nonce: Option<&str>,
    ) -> bool {
        let stored = dpop_nonce.is_some_and(|nonce| self.store(uri, nonce));
        stored && status == 400 && error_code(body).as_deref() == Some("use_dpop_nonce")
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
        // The map holds plain strings, so a panic elsewhere cannot leave it
        // half-updated.
        self.nonces.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The `error` member of an OAuth error response (RFC 6749 section 5.2).
fn error_code(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    value.get("error")?.as_str().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN_URI: &str = "https://server.example.com/token";
    const NONCE: &str = "eyJ7S_zG.eyJH0-Z.HX4w-7v";
    /// RFC 9449 figure 20.
    const USE_DPOP_NONCE: &[u8] = br#"{
     "error": "use_dpop_nonce",
     "error_description":
       "Authorization server requires nonce in DPoP proof"
    }"#;

    #[test]
    fn figure_20_asks_for_a_retry() {
        let cache = NonceCache::default();
        assert!(cache.observe_token_response(TOKEN_URI, 400, USE_DPOP_NONCE, Some(NONCE)));
        assert_eq!(cache.get(TOKEN_URI).as_deref(), Some(NONCE));
    }

    #[test]
    fn use_dpop_nonce_without_a_nonce_is_not_retried() {
        let cache = NonceCache::default();
        assert!(!cache.observe_token_response(TOKEN_URI, 400, USE_DPOP_NONCE, None));
        assert!(!cache.observe_token_response(TOKEN_URI, 400, USE_DPOP_NONCE, Some("")));
        assert_eq!(cache.get(TOKEN_URI), None);
    }

    #[test]
    fn other_errors_store_the_nonce_without_a_retry() {
        let cache = NonceCache::default();
        let body = br#"{"error":"invalid_grant"}"#;
        assert!(!cache.observe_token_response(TOKEN_URI, 400, body, Some(NONCE)));
        assert!(!cache.observe_token_response(TOKEN_URI, 401, USE_DPOP_NONCE, Some(NONCE)));
        assert!(!cache.observe_token_response(TOKEN_URI, 400, b"not json", Some(NONCE)));
        assert_eq!(cache.get(TOKEN_URI).as_deref(), Some(NONCE));
    }

    #[test]
    fn figure_23_nonce_on_success_is_kept() {
        // RFC 9449 section 8.2, figure 23.
        let cache = NonceCache::default();
        assert!(!cache.observe_token_response(
            TOKEN_URI,
            200,
            b"{}",
            Some("eyJ7S_zG.eyJbYu3.xQmBj-1")
        ));
        assert_eq!(
            cache.get("https://server.example.com/par").as_deref(),
            Some("eyJ7S_zG.eyJbYu3.xQmBj-1")
        );
    }

    #[test]
    fn nonces_are_kept_per_origin() {
        // RFC 9449 section 9: a nonce is used only at the issuing server.
        let cache = NonceCache::default();
        assert!(cache.store(TOKEN_URI, NONCE));
        assert_eq!(
            cache.get("https://SERVER.example.com:443/other").as_deref(),
            Some(NONCE)
        );
        assert_eq!(
            cache.get("https://resource.example.org/protectedresource"),
            None
        );
        assert_eq!(cache.get("http://server.example.com/token"), None);
        assert_eq!(cache.get("https://server.example.com:8443/token"), None);
    }
}
