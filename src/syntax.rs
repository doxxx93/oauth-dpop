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

/// The form in which a verifier compares `htu` with the request URI
/// (RFC 9449 section 4.3, check 9): an absolute `http` or `https` URI
/// without query and fragment, after the syntax-based and scheme-based
/// normalization of RFC 3986 sections 6.2.2 and 6.2.3:
///
/// - scheme and host lowercased (6.2.2.1);
/// - percent-encoded unreserved characters decoded and the hex digits of
///   the other triplets uppercased (6.2.2.1, 6.2.2.2);
/// - dot segments removed from the path (6.2.2.3);
/// - an empty or default port dropped and an empty path made `/` (6.2.3).
///
/// Empty path segments and a trailing `/` are kept: RFC 3986 does not make
/// `/a//b` equal to `/a/b`, or `/a/` to `/a`. The port is compared as a
/// number, so `:0443` is `:443`.
///
/// The query and fragment are not looked at, so characters outside RFC
/// 3986 there (`?q=a|b`, which `http::Uri` and reqwest send as is) do not
/// matter. In the path, such characters other than `\` are
/// percent-encoded, so `/a|b` is `/a%7Cb` and `/café` is `/caf%C3%A9`
/// (RFC 3987 section 3.1); `\` is refused, since WHATWG URL parsers read
/// it as `/`.
///
/// Returns `None` for anything else, including URIs with user
/// information, which a recipient "SHOULD ... treat ... as an error"
/// (RFC 9110 section 4.2.4).
#[cfg(feature = "verifier")]
pub(crate) fn normalize_htu(uri: &str) -> Option<String> {
    use std::fmt::Write;

    let uri = without_query(uri);
    let (scheme, rest) = uri.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    // Visible ASCII but `\`, or non-ASCII, in the path; is_host_port checks
    // the authority.
    let path_byte = |b: u8| (b.is_ascii_graphic() && b != b'\\') || !b.is_ascii();
    if !is_host_port(authority) || !path.bytes().all(path_byte) {
        return None;
    }
    let (host, port) = match authority.rfind(':') {
        Some(colon) if !authority[colon..].contains(']') => {
            (&authority[..colon], Some(&authority[colon + 1..]))
        }
        _ => (authority, None),
    };

    let mut normalized = scheme;
    normalized.push_str("://");
    push_percent_normalized(&mut normalized, host, true)?;
    if let Some(port) = port.filter(|p| !p.is_empty()) {
        let port: u16 = port.parse().ok()?;
        if port != default_port {
            write!(normalized, ":{port}").expect("writing to a String");
        }
    }

    let mut decoded = String::with_capacity(path.len());
    push_percent_normalized(&mut decoded, path, false)?;
    if decoded.is_empty() {
        normalized.push('/');
    } else {
        normalized.push_str(&remove_dot_segments(&decoded));
    }
    Some(normalized)
}

/// Whether the path of `uri` has a `.` or `..` segment, also spelled with
/// `%2E`. A server routes on the path as sent, while `normalize_htu`
/// removes dot segments (RFC 3986 section 6.2.2.3), so a request URI with
/// them would be checked as one resource and served as another.
#[cfg(feature = "verifier")]
pub(crate) fn has_dot_segment(uri: &str) -> bool {
    let uri = without_query(uri);
    let rest = uri.split_once("://").map_or(uri, |(_, rest)| rest);
    let path = rest.find('/').map_or("", |slash| &rest[slash..]);
    path.split('/').any(|segment| {
        let dots = segment.to_ascii_lowercase().replace("%2e", ".");
        dots == "." || dots == ".."
    })
}

/// Appends `s` to `out` with percent-encoded unreserved characters decoded
/// and the other triplets in uppercase hex (RFC 3986 sections 6.2.2.1 and
/// 6.2.2.2), lowercasing letters if `lowercase`. Characters RFC 3986 does
/// not allow are percent-encoded. `None` for a `%` that does not start a
/// triplet.
#[cfg(feature = "verifier")]
fn push_percent_normalized(out: &mut String, s: &str, lowercase: bool) -> Option<()> {
    let case = |b: u8| {
        if lowercase { b.to_ascii_lowercase() } else { b }
    };
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = |b: Option<&u8>| char::from(*b?).to_digit(16);
            let value = u8::try_from(hex(bytes.get(i + 1))? * 16 + hex(bytes.get(i + 2))?)
                .expect("two hex digits fit in a byte");
            // unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~" (section 2.3)
            if value.is_ascii_alphanumeric() || b"-._~".contains(&value) {
                out.push(char::from(case(value)));
            } else {
                out.push_str(&format!("%{value:02X}"));
            }
            i += 3;
        } else if is_uri_char(bytes[i]) {
            out.push(char::from(case(bytes[i])));
            i += 1;
        } else {
            out.push_str(&format!("%{:02X}", bytes[i]));
            i += 1;
        }
    }
    Some(())
}

/// RFC 3986 section 5.2.4, `remove_dot_segments`, for an absolute path.
#[cfg(feature = "verifier")]
fn remove_dot_segments(path: &str) -> String {
    fn pop_segment(output: &mut String) {
        let cut = output.rfind('/').unwrap_or(0);
        output.truncate(cut);
    }

    let mut input = path;
    let mut output = String::with_capacity(path.len());
    while !input.is_empty() {
        if let Some(rest) = input
            .strip_prefix("../")
            .or_else(|| input.strip_prefix("./"))
        {
            // A.
            input = rest;
        } else if input.starts_with("/./") {
            // B.
            input = &input[2..];
        } else if input == "/." {
            input = "/";
        } else if input.starts_with("/../") {
            // C.
            input = &input[3..];
            pop_segment(&mut output);
        } else if input == "/.." {
            input = "/";
            pop_segment(&mut output);
        } else if input == "." || input == ".." {
            // D.
            input = "";
        } else {
            // E: move the first segment, with its leading "/", to the output.
            let start = usize::from(input.starts_with('/'));
            let end = input[start..].find('/').map_or(input.len(), |i| i + start);
            output.push_str(&input[..end]);
            input = &input[end..];
        }
    }
    output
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
    ///
    /// The query and fragment, which neither `htu` nor the origin uses, are
    /// not checked.
    fn parse(uri: &'a str) -> Option<Self> {
        let uri = without_query(uri);
        if !uri.bytes().all(is_uri_char) {
            return None;
        }
        let (scheme, rest) = uri.split_once("://")?;
        if !(scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http")) {
            return None;
        }
        let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        // RFC 9110 section 4.2.1: no "http" URI with an empty host.
        if !is_host_port(host_port) {
            return None;
        }
        Some(Self {
            scheme,
            host_port,
            path,
        })
    }
}

/// `uri` up to its query or fragment.
fn without_query(uri: &str) -> &str {
    &uri[..uri.find(['?', '#']).unwrap_or(uri.len())]
}

/// `host [ ":" port ]` (RFC 3986 section 3.2.2 and 3.2.3) with a non-empty
/// host: an IPv6 address in brackets, or a `reg-name` (which covers IPv4
/// addresses). IPvFuture literals and zone IDs are not taken.
pub(crate) fn is_host_port(host_port: &str) -> bool {
    let (host_ok, port) = match host_port.strip_prefix('[') {
        // IP-literal, of which only IPv6address (RFC 4291 section 2.2, as
        // std parses it): no zone ID, no IPvFuture.
        Some(literal) => match literal.split_once(']') {
            Some((address, port)) => (address.parse::<std::net::Ipv6Addr>().is_ok(), port),
            None => return false,
        },
        None => {
            let (host, port) = match host_port.find(':') {
                Some(colon) => host_port.split_at(colon),
                None => (host_port, ""),
            };
            // reg-name = *( unreserved / pct-encoded / sub-delims )
            let reg_name = host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~%!$&'()*+,;=".contains(&b));
            (!host.is_empty() && reg_name, port)
        }
    };
    let port_ok = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_digit()));
    host_ok && port_ok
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
            // Characters outside RFC 3986 in the query or fragment, as
            // reqwest sends them, do not matter.
            (
                "https://rs.example.com/api?q=a|b&f={x}&c=^`\\#\"y\"",
                "https://rs.example.com/api",
            ),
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
            // RFC 3986 section 3.2: one port, and an IPv6 address inside
            // brackets.
            "https://server.example.com:8443:443/x",
            "http://a:1:80/x",
            "https://[evil]/x",
            "https://[::1]x/",
            "https://[::1%25eth0]/",
            "https://a[b]/",
            // Brackets with hex digits, colons and dots that are no IPv6
            // address (RFC 3986 section 3.2.2).
            "https://[:]/",
            "https://[.:.]/",
            "https://[1.2.3.4:]/",
            "https://[1:2:3:4:5:6:7:8:9:a]/",
            "https://[v1.x]/",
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

    #[cfg(feature = "verifier")]
    #[test]
    fn normalize_htu_applies_rfc_3986_normalization() {
        // RFC 9449 section 4.3: syntax-based (RFC 3986 section 6.2.2) and
        // scheme-based (section 6.2.3) normalization before comparing htu.
        for (uri, normalized) in [
            // 6.2.2.1: scheme and host case.
            (
                "HTTPS://Server.Example.COM/a",
                "https://server.example.com/a",
            ),
            // 6.2.2.1 and 6.2.2.2: hex digits uppercase, unreserved decoded.
            (
                "https://s.example/%7efoo/%7bx%7d",
                "https://s.example/~foo/%7Bx%7D",
            ),
            ("https://s.example/%41%2D%2e", "https://s.example/A-."),
            ("https://s.example/a%2Fb", "https://s.example/a%2Fb"),
            ("https://%53.example/", "https://s.example/"),
            // 6.2.2.3: dot segments (RFC 3986 section 5.2.4 examples).
            ("https://s.example/a/b/c/./../../g", "https://s.example/a/g"),
            (
                "https://s.example/a/./b/../b/%63/",
                "https://s.example/a/b/c/",
            ),
            ("https://s.example/..", "https://s.example/"),
            ("https://s.example/a/%2E%2E/b", "https://s.example/b"),
            // 6.2.3: default and empty ports, empty path.
            ("http://example.com", "http://example.com/"),
            ("http://example.com:/", "http://example.com/"),
            ("http://example.com:80/", "http://example.com/"),
            ("https://example.com:443", "https://example.com/"),
            ("https://example.com:0443/", "https://example.com/"),
            ("https://example.com:80/", "https://example.com:80/"),
            ("http://[::1]:8080/a", "http://[::1]:8080/a"),
            ("http://[::1]/a", "http://[::1]/a"),
            ("http://[::A]:80/", "http://[::a]/"),
            (
                "https://[2001:DB8::1]:8443/a",
                "https://[2001:db8::1]:8443/a",
            ),
            ("https://[::ffff:192.0.2.1]/", "https://[::ffff:192.0.2.1]/"),
            // Query and fragment are ignored (RFC 9449 section 4.3, check 9).
            ("https://s.example/a?b=c#d", "https://s.example/a"),
            ("https://s.example?b", "https://s.example/"),
        ] {
            assert_eq!(normalize_htu(uri).as_deref(), Some(normalized), "{uri}");
        }
    }

    #[cfg(feature = "verifier")]
    #[test]
    fn normalize_htu_keeps_what_rfc_3986_keeps() {
        // Path case, empty segments and a trailing slash are significant.
        for (a, b) in [
            ("https://s.example/API", "https://s.example/api"),
            ("https://s.example/a//b", "https://s.example/a/b"),
            ("https://s.example/a/", "https://s.example/a"),
            ("https://s.example/a%2Fb", "https://s.example/a/b"),
            ("http://s.example/", "https://s.example/"),
        ] {
            assert_ne!(normalize_htu(a), normalize_htu(b), "{a} vs {b}");
        }
    }

    #[cfg(feature = "verifier")]
    #[test]
    fn normalize_htu_rejects_userinfo_and_bad_uris() {
        for uri in [
            // RFC 9110 section 4.2.4: userinfo is an error for recipients.
            "https://user@s.example/",
            "https://user:pw@s.example/",
            "/token",
            "ftp://s.example/",
            "https:///x",
            "https://s.example:65536/",
            "https://s.example:x/",
            "https://s.example/%zz",
            "https://s.example/%4",
            r"https://evil.example\@good.example/",
            "https://s.example/a b",
            r"https://s.example/a\b",
            "https://s.example:8443:443/",
            "https://[evil]/",
        ] {
            assert_eq!(normalize_htu(uri), None, "{uri}");
        }
    }

    #[cfg(feature = "verifier")]
    #[test]
    fn normalize_htu_takes_what_http_stacks_send() {
        // The query is dropped unread; other characters outside RFC 3986
        // are percent-encoded in the path.
        for (uri, normalized) in [
            ("https://s.example/api?q=a|b&f={x}", "https://s.example/api"),
            ("https://s.example/api#\"frag\"", "https://s.example/api"),
            ("https://s.example/a|b", "https://s.example/a%7Cb"),
            ("https://s.example/a%7cb", "https://s.example/a%7Cb"),
            (
                "https://s.example/{x}^`\"",
                "https://s.example/%7Bx%7D%5E%60%22",
            ),
            // Raw UTF-8 in the path, which http::Uri and hyper accept, is
            // its percent-encoded form (RFC 3987 section 3.1).
            ("https://s.example/caf\u{e9}", "https://s.example/caf%C3%A9"),
            ("https://s.example/caf%c3%a9", "https://s.example/caf%C3%A9"),
            // An absolute-form URI with a query and no path.
            ("https://s.example?x=1", "https://s.example/"),
        ] {
            assert_eq!(normalize_htu(uri).as_deref(), Some(normalized), "{uri}");
        }
    }

    #[cfg(feature = "verifier")]
    #[test]
    fn dot_segments() {
        for uri in [
            "https://s.example/..",
            "https://s.example/../admin",
            "https://s.example/a/./b",
            "https://s.example/a/%2e%2E/b",
            "https://s.example/%2E",
            "https://s.example/a/..?x",
        ] {
            assert!(has_dot_segment(uri), "{uri}");
        }
        for uri in [
            "https://s.example/",
            "https://s.example/a.b/...",
            "https://s.example/.well-known/x",
            "https://s.example/a?x=/../",
            "https://s.example/a#/../",
            "https://s.example",
        ] {
            assert!(!has_dot_segment(uri), "{uri}");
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
