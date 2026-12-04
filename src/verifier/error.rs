use std::fmt;

use super::BoxError;

/// Why [`Verifier::verify`](super::Verifier::verify) refused a request.
///
/// [`VerifyError::error_code`] is the OAuth error code for the response;
/// [`VerifyError::nonce`] is the nonce to send in `DPoP-Nonce` with it. A
/// token endpoint answers `400` with the code in a JSON body (RFC 9449
/// sections 5 and 8); a protected resource answers `401` with
/// `WWW-Authenticate: DPoP error="<code>"` (sections 7.1 and 9).
#[derive(Debug)]
#[non_exhaustive]
pub enum VerifyError {
    /// The DPoP proof fails a check of RFC 9449 section 4.3, or is a
    /// replay (section 11.1). Error code `invalid_dpop_proof`.
    InvalidProof(ProofError),
    /// The proof was signed with another key than the one the access token
    /// is bound to (RFC 9449 section 4.3, check 12). Error code
    /// `invalid_token`, as in RFC 9449 figure 16.
    KeyMismatch,
    /// The proof has no nonce, or one the server no longer accepts (RFC
    /// 9449 sections 8, 9 and 11.3). Error code `use_dpop_nonce`; send the
    /// nonce in a `DPoP-Nonce` header so the client can retry with it.
    UseNonce(String),
    /// The request URI given to the verifier is not an absolute `http` or
    /// `https` URI with a host and no user information, which is a mistake
    /// on the server side, or its path has a `.` or `..` segment, which a
    /// client does not send (RFC 3986 section 5.2.4) and the server would
    /// route differently from what was checked.
    InvalidRequestUri,
    /// The replay store or the nonce policy failed, or the replay store is
    /// full. The proof could not be checked; answer `503 Service
    /// Unavailable` or `500 Internal Server Error`.
    Unavailable(BoxError),
}

impl VerifyError {
    /// The OAuth error code for the response: `invalid_dpop_proof`,
    /// `invalid_token` or `use_dpop_nonce` (RFC 9449 sections 5, 7.1 and
    /// 8). `None` when the request could not be checked.
    pub fn error_code(&self) -> Option<&'static str> {
        match self {
            VerifyError::InvalidProof(_) => Some("invalid_dpop_proof"),
            VerifyError::KeyMismatch => Some("invalid_token"),
            VerifyError::UseNonce(_) => Some("use_dpop_nonce"),
            VerifyError::InvalidRequestUri | VerifyError::Unavailable(_) => None,
        }
    }

    /// The fresh nonce of a [`VerifyError::UseNonce`], for the `DPoP-Nonce`
    /// response header.
    pub fn nonce(&self) -> Option<&str> {
        match self {
            VerifyError::UseNonce(nonce) => Some(nonce),
            _ => None,
        }
    }

    /// A short description for the `error_description` response
    /// parameter, meant for developers (RFC 6750 section 3).
    pub fn description(&self) -> &'static str {
        match self {
            VerifyError::InvalidProof(error) => error.description(),
            VerifyError::KeyMismatch => "Invalid DPoP key binding",
            VerifyError::UseNonce(_) => "A DPoP nonce is required",
            VerifyError::InvalidRequestUri => "The request URI is not valid",
            VerifyError::Unavailable(_) => "The DPoP proof could not be checked",
        }
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::Unavailable(error) => write!(f, "{}: {error}", self.description()),
            _ => f.write_str(self.description()),
        }
    }
}

impl std::error::Error for VerifyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            VerifyError::Unavailable(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

/// The check of RFC 9449 section 4.3 that a DPoP proof failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProofError {
    /// There is no `DPoP` header (checks 1 and 2).
    Missing,
    /// There is more than one `DPoP` header (check 1).
    MultipleHeaders,
    /// The header value is not a single well-formed JWT (check 2).
    Malformed,
    /// A required claim is missing or has the wrong type (check 3): `jti`,
    /// `htm`, `htu` or `iat` (section 4.2).
    MissingClaim(&'static str),
    /// The `jti` claim is empty or longer than the verifier keeps (section
    /// 11.1: "reject DPoP proof JWTs with unnecessarily large jti values").
    InvalidJti,
    /// `typ` is not `dpop+jwt` (check 4).
    InvalidType,
    /// The header has a `crit` parameter, which names extensions the
    /// verifier does not understand (RFC 7515 section 4.1.11).
    UnsupportedCritical,
    /// `alg` is missing, not an asymmetric signature algorithm, not
    /// supported, or not allowed by the verifier (check 5).
    UnsupportedAlgorithm,
    /// `jwk` is missing, malformed, or not a key for `alg`.
    InvalidKey,
    /// `jwk` contains a private key (check 7).
    PrivateKey,
    /// The signature does not verify with `jwk` (check 6).
    InvalidSignature,
    /// `htm` is not the request method (check 8).
    MethodMismatch,
    /// `htu` is not the request URI (check 9).
    UriMismatch,
    /// `iat` is too far in the future (check 11 and section 11.1).
    IssuedInFuture,
    /// `iat` is too old (check 11 and section 11.1).
    Expired,
    /// `ath` is missing or is not the hash of the access token (check 12).
    AccessTokenHashMismatch,
    /// A proof with the same `jti` was already used for this URI (section
    /// 11.1).
    Replayed,
}

impl ProofError {
    /// A short description, for logs and `error_description`.
    pub fn description(&self) -> &'static str {
        match self {
            ProofError::Missing => "Missing DPoP proof",
            ProofError::MultipleHeaders => "More than one DPoP header",
            ProofError::Malformed => "The DPoP proof is not a well-formed JWT",
            ProofError::MissingClaim("jti") => "The DPoP proof has no jti claim",
            ProofError::MissingClaim("htm") => "The DPoP proof has no htm claim",
            ProofError::MissingClaim("htu") => "The DPoP proof has no htu claim",
            ProofError::MissingClaim("iat") => "The DPoP proof has no iat claim",
            ProofError::MissingClaim(_) => "The DPoP proof lacks a required claim",
            ProofError::InvalidJti => "The DPoP proof jti is empty or too long",
            ProofError::InvalidType => "The DPoP proof typ is not dpop+jwt",
            ProofError::UnsupportedCritical => "The DPoP proof has unsupported critical headers",
            ProofError::UnsupportedAlgorithm => "Unsupported DPoP proof algorithm",
            ProofError::InvalidKey => "Invalid DPoP proof jwk",
            ProofError::PrivateKey => "The DPoP proof jwk contains a private key",
            ProofError::InvalidSignature => "Invalid DPoP proof signature",
            ProofError::MethodMismatch => "The DPoP proof htm does not match the request",
            ProofError::UriMismatch => "The DPoP proof htu does not match the request",
            ProofError::IssuedInFuture => "The DPoP proof iat is in the future",
            ProofError::Expired => "The DPoP proof is too old",
            ProofError::AccessTokenHashMismatch => {
                "The DPoP proof ath does not match the access token"
            }
            ProofError::Replayed => "The DPoP proof was already used",
        }
    }
}

impl fmt::Display for ProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.description())
    }
}

impl std::error::Error for ProofError {}
