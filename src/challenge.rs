//! A small parser for `WWW-Authenticate` challenges (RFC 9110 section
//! 11.6.1), enough to find a `DPoP` challenge and its `error` parameter.

/// One challenge: its scheme and its auth-params. A token68 challenge
/// (`Basic abc==`) has no params here.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Challenge {
    pub(crate) scheme: String,
    pub(crate) params: Vec<(String, String)>,
}

impl Challenge {
    /// The value of the param `name`, matched without regard to case
    /// (RFC 9110 section 11.2).
    pub(crate) fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Parses the challenges in all `WWW-Authenticate` field values.
///
/// ```text
/// WWW-Authenticate = #challenge
/// challenge  = auth-scheme [ 1*SP ( token68 / #auth-param ) ]
/// auth-param = token BWS "=" BWS ( token / quoted-string )
/// ```
///
/// Malformed parts are skipped rather than reported: the result only
/// decides whether to retry a request.
pub(crate) fn parse<I, S>(values: I) -> Vec<Challenge>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut challenges: Vec<Challenge> = Vec::new();
    for value in values {
        for element in split_list(value.as_ref()) {
            let (token, rest) = take_token(element);
            if token.is_empty() {
                continue;
            }
            let after_space = rest.trim_start();
            if after_space.starts_with('=') && !rest.trim_start_matches('=').is_empty() {
                // `name = value`: a param of the current challenge.
                if let Some(challenge) = challenges.last_mut() {
                    let value = unquote(after_space[1..].trim());
                    challenge.params.push((token.to_owned(), value));
                }
                continue;
            }
            // A new challenge, maybe with its first param or a token68.
            let mut challenge = Challenge {
                scheme: token.to_owned(),
                params: Vec::new(),
            };
            let (name, rest) = take_token(after_space);
            let rest = rest.trim_start();
            if !name.is_empty() && rest.starts_with('=') && !is_token68_tail(rest) {
                challenge
                    .params
                    .push((name.to_owned(), unquote(rest[1..].trim())));
            }
            challenges.push(challenge);
        }
    }
    challenges
}

/// Whether `rest` (starting with `=`) is only the `=` padding of a token68.
fn is_token68_tail(rest: &str) -> bool {
    rest.bytes().all(|b| b == b'=')
}

/// Splits a list at top-level commas, keeping quoted strings whole, and
/// drops empty elements (RFC 9110 section 5.6.1).
fn split_list(value: &str) -> Vec<&str> {
    split_on(value, ',')
}

/// Splits `value` at each `separator` outside quoted strings, trimming the
/// parts and dropping empty ones.
pub(crate) fn split_on(value: &str, separator: char) -> Vec<&str> {
    let mut elements = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, c) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if in_quotes && c == '\\' {
            escaped = true;
        } else if c == '"' {
            in_quotes = !in_quotes;
        } else if c == separator && !in_quotes {
            elements.push(value[start..i].trim());
            start = i + 1;
        }
    }
    elements.push(value[start..].trim());
    elements.retain(|e| !e.is_empty());
    elements
}

/// Splits a leading `token` (RFC 9110 section 5.6.2) off `s`.
fn take_token(s: &str) -> (&str, &str) {
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)))
        .unwrap_or(s.len());
    s.split_at(end)
}

/// The value of a `token` or `quoted-string` (RFC 9110 section 5.6.4).
pub(crate) fn unquote(value: &str) -> String {
    let Some(inner) = value.strip_prefix('"') else {
        return value.to_owned();
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => out.extend(chars.next()),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn challenge(scheme: &str, params: &[(&str, &str)]) -> Challenge {
        Challenge {
            scheme: scheme.to_owned(),
            params: params
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect(),
        }
    }

    #[test]
    fn figure_15_algs_only() {
        assert_eq!(
            parse([r#"DPoP algs="ES256 PS256""#]),
            [challenge("DPoP", &[("algs", "ES256 PS256")])]
        );
    }

    #[test]
    fn figure_16_invalid_token() {
        assert_eq!(
            parse([
                r#"DPoP error="invalid_token", error_description="Invalid DPoP key binding", algs="ES256""#
            ]),
            [challenge(
                "DPoP",
                &[
                    ("error", "invalid_token"),
                    ("error_description", "Invalid DPoP key binding"),
                    ("algs", "ES256"),
                ]
            )]
        );
    }

    #[test]
    fn figures_17_and_18_bearer_and_dpop() {
        assert_eq!(
            parse([r#"Bearer, DPoP algs="ES256 PS256""#]),
            [
                challenge("Bearer", &[]),
                challenge("DPoP", &[("algs", "ES256 PS256")]),
            ]
        );
        assert_eq!(
            parse([
                r#"Bearer error="invalid_token", error_description="Invalid token", DPoP algs="ES256 PS256""#
            ]),
            [
                challenge(
                    "Bearer",
                    &[
                        ("error", "invalid_token"),
                        ("error_description", "Invalid token")
                    ]
                ),
                challenge("DPoP", &[("algs", "ES256 PS256")]),
            ]
        );
    }

    #[test]
    fn figure_19_errors_in_both() {
        let challenges = parse([concat!(
            r#"Bearer error="invalid_request", "#,
            r#"error_description="Multiple methods used to include access token", "#,
            r#"DPoP algs="ES256 PS256", error="invalid_request", "#,
            r#"error_description="Multiple methods used to include access token""#,
        )]);
        assert_eq!(challenges.len(), 2);
        assert_eq!(challenges[1].scheme, "DPoP");
        assert_eq!(challenges[1].param("error"), Some("invalid_request"));
        assert_eq!(challenges[1].param("ALGS"), Some("ES256 PS256"));
    }

    #[test]
    fn figure_24_use_dpop_nonce() {
        let challenges = parse([
            r#"DPoP error="use_dpop_nonce", error_description="Resource server requires nonce in DPoP proof""#,
        ]);
        assert_eq!(challenges[0].param("error"), Some("use_dpop_nonce"));
    }

    #[test]
    fn several_field_values_and_odd_spacing() {
        let challenges = parse([
            r#"Basic realm="a, b", Newauth"#,
            r#"dpop   error = use_dpop_nonce ,, algs="ES256""#,
        ]);
        assert_eq!(
            challenges,
            [
                challenge("Basic", &[("realm", "a, b")]),
                challenge("Newauth", &[]),
                challenge("dpop", &[("error", "use_dpop_nonce"), ("algs", "ES256")]),
            ]
        );
    }

    #[test]
    fn quoted_strings_with_escapes() {
        let challenges = parse([r#"DPoP error_description="say \"hi\", then go", error="x""#]);
        assert_eq!(
            challenges[0].param("error_description"),
            Some(r#"say "hi", then go"#)
        );
        assert_eq!(challenges[0].param("error"), Some("x"));
    }

    #[test]
    fn token68_is_not_a_param() {
        assert_eq!(
            parse(["Basic abc==, DPoP"]),
            [challenge("Basic", &[]), challenge("DPoP", &[])]
        );
    }

    #[test]
    fn garbage_does_not_panic() {
        for value in [
            "",
            ",",
            "=",
            "=x",
            "\"",
            "DPoP \"",
            "a=\"",
            "\\",
            "DPoP error=",
        ] {
            let _ = parse([value]);
        }
    }
}
