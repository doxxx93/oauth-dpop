//! Syntax checks and URI handling shared by proofs and nonce caching.

use crate::Error;

/// The `htu` claim value for `uri`: the target URI without query and
/// fragment (RFC 9449 section 4.2), and without user information, which a
/// sender "MUST NOT generate" in a target URI (RFC 9110 section 4.2.4).
/// Scheme and host are otherwise kept as given.
pub(crate) fn htu(uri: &str) -> Result<String, Error> {
    let uri = HttpUri::parse(uri).ok_or(Error::InvalidUri)?;
    Ok(format!("{}://{}{}", uri.scheme, uri.host_port, uri.path))
}

/// The origin of an absolute `http` or `https` URI, used as the nonce cache
/// key: scheme and host lowercased, user information dropped and the
/// default port removed. A nonce is only valid at the server that issued it
/// (RFC 9449 section 9).
pub(crate) fn origin(uri: &str) -> Option<String> {
    let uri = HttpUri::parse(uri)?;
    let scheme = uri.scheme.to_ascii_lowercase();
    let mut host_port = uri.host_port.to_ascii_lowercase();
    let default_port = if scheme == "https" { ":443" } else { ":80" };
    if host_port.ends_with(default_port) {
        host_port.truncate(host_port.len() - default_port.len());
    }
    Some(format!("{scheme}://{host_port}"))
}

/// The parts of an absolute `http` or `https` URI that `htu` and the origin
/// are made of.
struct HttpUri<'a> {
    scheme: &'a str,
    /// The authority without user information: `host[:port]`.
    host_port: &'a str,
    /// The path, without query and fragment.
    path: &'a str,
}

impl<'a> HttpUri<'a> {
    /// Splits `uri` as RFC 3986 section 3 does. Characters that RFC 3986
    /// does not allow in a URI are refused rather than guessed at: HTTP
    /// clients built on the WHATWG URL standard read `\` as `/`, so
    /// `https://a.example\@b.example/` is a request to `a.example` that a
    /// plain RFC 3986 split would attribute to `b.example`.
    fn parse(uri: &'a str) -> Option<Self> {
        if !uri.bytes().all(is_uri_char) {
            return None;
        }
        let (scheme, rest) = uri.split_once("://")?;
        if !(scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http")) {
            return None;
        }
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, after) = rest.split_at(authority_end);
        let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        // RFC 9110 section 4.2.1: no "http" URI with an empty host.
        if !is_host_port(host_port) {
            return None;
        }
        let path = &after[..after.find(['?', '#']).unwrap_or(after.len())];
        Some(Self {
            scheme,
            host_port,
            path,
        })
    }
}

/// `host [ ":" port ]` with a non-empty host (RFC 3986 section 3.2).
fn is_host_port(host_port: &str) -> bool {
    let (host, port) = if host_port.starts_with('[') {
        // IP-literal: `[...]`, then an optional port.
        match host_port.find(']') {
            Some(end) => (&host_port[..=end], &host_port[end + 1..]),
            None => return false,
        }
    } else {
        match host_port.rfind(':') {
            Some(colon) => (&host_port[..colon], &host_port[colon..]),
            None => (host_port, ""),
        }
    };
    let port_ok =
        port.is_empty() || (port.starts_with(':') && port[1..].bytes().all(|b| b.is_ascii_digit()));
    host.len() > usize::from(host.starts_with('[')) * 2 && port_ok
}

/// A character RFC 3986 allows in a URI: unreserved, reserved or `%`.
fn is_uri_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&b)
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
        for (uri, htu_value) in [
            (
                "https://server.example.com/token?a=b#c",
                "https://server.example.com/token",
            ),
            (
                "https://server.example.com/token#c?d",
                "https://server.example.com/token",
            ),
            ("https://server.example.com?x", "https://server.example.com"),
            ("HTTP://server.example.com/a", "HTTP://server.example.com/a"),
            (
                "https://server.example.com:8443/a/b",
                "https://server.example.com:8443/a/b",
            ),
            ("http://[::1]:8080/a", "http://[::1]:8080/a"),
        ] {
            assert_eq!(htu(uri).as_deref(), Ok(htu_value), "{uri}");
        }
    }

    #[test]
    fn htu_drops_user_information() {
        // RFC 9110 section 4.2.4: a sender MUST NOT generate userinfo in a
        // target URI, so it must not be in htu either.
        assert_eq!(
            htu("https://client:s3cret@server.example.com/token").as_deref(),
            Ok("https://server.example.com/token")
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
    fn htu_rejects_empty_hosts_and_bad_ports() {
        // RFC 9110 section 4.2.1: no "http" URI with an empty host.
        for uri in [
            "https://user@/x",
            "https://:443/x",
            "https://user@:443/",
            "https://[]/x",
            "https://[::1/x",
            "https://server.example.com:44x/",
        ] {
            assert_eq!(htu(uri), Err(Error::InvalidUri), "{uri}");
            assert_eq!(origin(uri), None, "{uri}");
        }
    }

    #[test]
    fn rejects_characters_outside_rfc_3986() {
        // WHATWG URL parsers (reqwest's url) read `\` as `/`: this is a
        // request to evil.example, not good.example.
        for uri in [
            r"https://evil.example\@good.example/api",
            "https://server.example.com/a b",
            "https://server.example.com/\u{e9}",
            "https://server.example.com/a\tb",
            "https://server.example.com/\"x\"",
        ] {
            assert_eq!(htu(uri), Err(Error::InvalidUri), "{uri}");
            assert_eq!(origin(uri), None, "{uri}");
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
