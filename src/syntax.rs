//! Syntax checks and URI handling shared by proofs and nonce caching.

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

/// The origin of an absolute `http` or `https` URI, used as the nonce cache
/// key: scheme and host lowercased, user information dropped and the
/// default port removed. A nonce is only valid at the server that issued it
/// (RFC 9449 section 9).
pub(crate) fn origin(uri: &str) -> Option<String> {
    let rest = strip_http_scheme(uri)?;
    let scheme = &uri[..uri.len() - rest.len() - 3];
    let authority = authority(rest);
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if host_port.is_empty() {
        return None;
    }
    let scheme = scheme.to_ascii_lowercase();
    let mut host_port = host_port.to_ascii_lowercase();
    let default_port = if scheme == "https" { ":443" } else { ":80" };
    if host_port.ends_with(default_port) {
        host_port.truncate(host_port.len() - default_port.len());
    }
    Some(format!("{scheme}://{host_port}"))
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
    fn origin_normalizes_case_userinfo_and_default_port() {
        let expected = Some("https://server.example.com".to_owned());
        assert_eq!(origin("https://server.example.com/token"), expected);
        assert_eq!(origin("HTTPS://Server.Example.COM:443/x?y"), expected);
        assert_eq!(origin("https://user@server.example.com#f"), expected);
        assert_eq!(
            origin("https://server.example.com:8443/token"),
            Some("https://server.example.com:8443".to_owned())
        );
        assert_eq!(
            origin("http://localhost:80/a"),
            Some("http://localhost".to_owned())
        );
        assert_eq!(
            origin("http://[::1]:8080/a"),
            Some("http://[::1]:8080".to_owned())
        );
        assert_eq!(origin("/token"), None);
        assert_eq!(origin("https://user@/token"), None);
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
