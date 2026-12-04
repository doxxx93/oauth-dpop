//! Syntax checks and URI handling.

use crate::Error;

/// The `htu` claim value for `uri`: the URI without query and fragment
/// (RFC 9449 section 4.2). `uri` must be an absolute `http` or `https` URI.
pub(crate) fn htu(uri: &str) -> Result<&str, Error> {
    let rest = strip_http_scheme(uri).ok_or(Error::InvalidUri)?;
    if authority(rest).is_empty() {
        return Err(Error::InvalidUri);
    }
    let end = uri.find(['?', '#']).unwrap_or(uri.len());
    Ok(&uri[..end])
}

/// The part of `uri` after `http://` or `https://` (scheme matched without
/// regard to case), or `None` for any other URI.
fn strip_http_scheme(uri: &str) -> Option<&str> {
    let (scheme, rest) = uri.split_once("://")?;
    (scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http")).then_some(rest)
}

/// The authority at the start of a URI's hier-part.
fn authority(rest: &str) -> &str {
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    &rest[..end]
}

/// An HTTP method token (RFC 9110 sections 9.1 and 5.6.2).
pub(crate) fn is_method(method: &str) -> bool {
    !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// `token68` (RFC 9110 section 11.2), the syntax of an access token in the
/// `DPoP` authentication scheme (RFC 9449 section 7.1).
pub(crate) fn is_token68(value: &str) -> bool {
    let body = value.trim_end_matches('=');
    !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
}

/// `nonce = 1*NQCHAR` (RFC 9449 section 8.1), where
/// `NQCHAR = %x21 / %x23-5B / %x5D-7E`.
pub(crate) fn is_nonce(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x5B | 0x5D..=0x7E))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn htu_drops_query_and_fragment() {
        // RFC 9449 section 4.2: htu is the target URI "without query and
        // fragment parts".
        assert_eq!(
            htu("https://server.example.com/token?a=b#c"),
            Ok("https://server.example.com/token")
        );
        assert_eq!(
            htu("https://server.example.com/token#c?d"),
            Ok("https://server.example.com/token")
        );
        assert_eq!(
            htu("https://server.example.com?x"),
            Ok("https://server.example.com")
        );
        assert_eq!(
            htu("HTTP://server.example.com/a"),
            Ok("HTTP://server.example.com/a")
        );
    }

    #[test]
    fn htu_rejects_non_http_and_relative_uris() {
        for uri in [
            "/token",
            "server.example.com/token",
            "ftp://server.example.com/token",
            "https:///token",
            "https://?x",
            "",
        ] {
            assert_eq!(htu(uri), Err(Error::InvalidUri), "{uri}");
        }
    }

    #[test]
    fn token68() {
        // RFC 9449 figure 13's access token.
        assert!(is_token68("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"));
        assert!(is_token68("abc=="));
        assert!(!is_token68(""));
        assert!(!is_token68("=="));
        assert!(!is_token68("a=b"));
        assert!(!is_token68("a b"));
        assert!(!is_token68("a\r\nX-Injected: 1"));
    }

    #[test]
    fn nonce() {
        // RFC 9449 figures 20 and 23.
        assert!(is_nonce("eyJ7S_zG.eyJH0-Z.HX4w-7v"));
        assert!(is_nonce("eyJ7S_zG.eyJbYu3.xQmBj-1"));
        assert!(!is_nonce(""));
        assert!(!is_nonce("a b"));
        assert!(!is_nonce("a\"b"));
        assert!(!is_nonce("a\\b"));
        assert!(!is_nonce("caf\u{e9}"));
    }

    #[test]
    fn method() {
        assert!(is_method("POST"));
        assert!(is_method("GET"));
        assert!(!is_method(""));
        assert!(!is_method("GET /"));
        assert!(!is_method("P\"OST"));
    }
}
