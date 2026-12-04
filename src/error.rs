use std::fmt;

/// An error from creating a DPoP proof or loading a key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The private key is not a PKCS#8 PEM P-256 key.
    InvalidKey,
    /// The URI is not an absolute `http` or `https` URI with a host, or it
    /// has characters RFC 3986 does not allow in a URI.
    InvalidUri,
    /// The HTTP method is not a method token (RFC 9110 section 9.1).
    InvalidMethod,
    /// The access token does not have the `token68` syntax of the `DPoP`
    /// authentication scheme (RFC 9449 section 7.1).
    InvalidAccessToken,
    /// The nonce does not have the syntax of RFC 9449 section 8.1.
    InvalidNonce,
    /// The operating system's random number generator failed.
    Random,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::InvalidKey => "the private key is not a PKCS#8 PEM P-256 key",
            Error::InvalidUri => "the URI is not an absolute http or https URI",
            Error::InvalidMethod => "the HTTP method is not a valid method token",
            Error::InvalidAccessToken => "the access token is not a valid token68 value",
            Error::InvalidNonce => {
                "the DPoP nonce does not have the syntax of RFC 9449 section 8.1"
            }
            Error::Random => "the system random number generator failed",
        })
    }
}

impl std::error::Error for Error {}
