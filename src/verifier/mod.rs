//! Checking DPoP proofs on the server side (RFC 9449 section 4.3), for
//! authorization servers and resource servers.
//!
//! A [`Verifier`] runs the twelve checks of RFC 9449 section 4.3 on a
//! request's method, URI, `DPoP` header values and, at a protected
//! resource, its access token and the key that token is bound to. It keeps
//! accepted proofs in a [`ReplayStore`] so each is used once (section
//! 11.1), and asks a [`NoncePolicy`] about server nonces (sections 8 and
//! 9).
//!
//! Every algorithm Keycloak accepts is supported: ES256, ES384, ES512,
//! PS256, PS384, PS512, RS256, RS384, RS512 and Ed25519 (see
//! [`Algorithm`]).
//!
//! A protected resource answers a refused request with `401` and
//! `WWW-Authenticate: DPoP error="..."` (RFC 9449 sections 7.1 and 9),
//! which the `tower` feature's `DpopLayer` does. A token endpoint, as
//! below, answers `400` with the error in a JSON body (section 5).
//!
//! ```
//! use oauth_dpop::DpopKey;
//! use oauth_dpop::verifier::{Request, Verifier, VerifyError};
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let verifier = Verifier::new();
//!
//! // A client's token request.
//! let key = DpopKey::generate()?;
//! let proof = key.proof("POST", "https://server.example.com/token", None, None)?;
//!
//! // The server's side: the method, the URI the client used, and every
//! // `DPoP` header value of the request.
//! let request = Request::new("POST", "https://server.example.com/token", [proof.as_str()]);
//! let checked = match verifier.check(&request).await {
//!     Ok(checked) => checked,
//!     // A token endpoint answers 400 with `error.error_code()` in the
//!     // JSON body (RFC 9449 section 5), and `DPoP-Nonce: error.nonce()`
//!     // when there is one (section 8).
//!     Err(error) => return Err(error.into()),
//! };
//! // Validate the client and the grant, which may be bound to
//! // `checked.jkt()` already (a refresh token, `dpop_jkt`), and only then
//! // record the proof, so that requests without a valid grant do not fill
//! // the replay store.
//! let verified = verifier.record(checked).await?;
//! // Bind the new access token to `verified.jkt()` (`cnf.jkt`).
//! assert_eq!(verified.jkt(), key.jkt());
//! # Ok(())
//! # }
//! # tokio::runtime::Runtime::new().unwrap().block_on(run()).unwrap();
//! ```

mod alg;
mod error;
mod jwk;
mod nonce;
mod replay;

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::{Map, Value};

pub use alg::Algorithm;
pub use error::{ProofError, VerifyError};
pub use nonce::{DynNoncePolicy, HmacNonces, NoNonce, NonceOutcome, NoncePolicy, NonceRequest};
pub use replay::{DynReplayStore, MemoryReplayStore, ReplayEntry, ReplayStore};

use crate::{key, syntax};

/// The error type of [`ReplayStore`] and [`NoncePolicy`] implementations.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// The longest `DPoP` header value accepted. A proof with a 4096-bit RSA
/// key is under 3 KiB.
const MAX_PROOF_LEN: usize = 8 * 1024;
/// The longest `jti` accepted (RFC 9449 section 11.1).
const MAX_JTI_LEN: usize = 256;

/// The parts of an HTTP request that DPoP covers.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    method: &'a str,
    uri: &'a str,
    proof: Proofs<'a>,
    access_token: Option<(&'a str, &'a str)>,
}

/// How many `DPoP` headers a request has, and the value if one.
#[derive(Debug, Clone, Copy)]
enum Proofs<'a> {
    Missing,
    One(&'a str),
    Multiple,
}

impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("uri", &self.uri)
            .field("proof", &self.proof)
            .field(
                "access_token",
                &self.access_token.map(|(_, jkt)| ("<redacted>", jkt)),
            )
            .finish()
    }
}

impl<'a> Request<'a> {
    /// A request with its method, its absolute URI as the client addressed
    /// it, and the values of all its `DPoP` headers: pass every value, so
    /// that a request with more than one is refused (RFC 9449 section 4.3,
    /// check 1).
    ///
    /// The URI must be the external one: behind a reverse proxy, the
    /// scheme and host the client used, not those the server sees. The
    /// query is ignored (check 9). A path with `.` or `..` segments is
    /// refused with [`VerifyError::InvalidRequestUri`].
    pub fn new<I>(method: &'a str, uri: &'a str, proofs: I) -> Self
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut proofs = proofs.into_iter();
        let proof = match (proofs.next(), proofs.next()) {
            (None, _) => Proofs::Missing,
            (Some(proof), None) => Proofs::One(proof),
            (Some(_), Some(_)) => Proofs::Multiple,
        };
        Self {
            method,
            uri,
            proof,
            access_token: None,
        }
    }

    /// The access token sent with the request to a protected resource, and
    /// the JWK SHA-256 thumbprint of the key it is bound to: its `cnf.jkt`
    /// (RFC 9449 section 6). The proof must then carry the token's hash in
    /// `ath` and be signed with that key (check 12).
    ///
    /// How the token is validated, and where the thumbprint comes from (a
    /// JWT claim, token introspection), is up to the server.
    pub fn with_access_token(mut self, access_token: &'a str, bound_jkt: &'a str) -> Self {
        self.access_token = Some((access_token, bound_jkt));
        self
    }
}

/// A DPoP proof that passed every check.
#[derive(Debug, Clone)]
pub struct VerifiedProof {
    jkt: String,
    algorithm: Algorithm,
    jti: String,
    issued_at: SystemTime,
    next_nonce: Option<String>,
}

impl VerifiedProof {
    /// The JWK SHA-256 thumbprint of the proof's key (RFC 7638): the value
    /// an authorization server binds a new access token to (`cnf.jkt`,
    /// RFC 9449 section 6.1) and compares with `dpop_jkt` (section 10).
    pub fn jkt(&self) -> &str {
        &self.jkt
    }

    /// The algorithm the proof was signed with.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The proof's `jti`.
    pub fn jti(&self) -> &str {
        &self.jti
    }

    /// The proof's `iat`.
    pub fn issued_at(&self) -> SystemTime {
        self.issued_at
    }

    /// A new nonce from the [`NoncePolicy`] to send in a `DPoP-Nonce`
    /// header of the successful response (RFC 9449 section 8.2).
    pub fn next_nonce(&self) -> Option<&str> {
        self.next_nonce.as_deref()
    }
}

/// A DPoP proof that passed every check but is not recorded in the replay
/// store yet: pass it to [`Verifier::record`]. Until then it can be
/// replayed.
#[derive(Debug, Clone)]
#[must_use = "a proof that is not recorded can be replayed: pass it to `Verifier::record`"]
pub struct CheckedProof {
    proof: VerifiedProof,
    htu: String,
    expires_at: SystemTime,
}

impl CheckedProof {
    /// The JWK SHA-256 thumbprint of the proof's key (RFC 7638), to
    /// compare with what a grant is bound to: a refresh token's key, or
    /// `dpop_jkt` (RFC 9449 section 10).
    pub fn jkt(&self) -> &str {
        self.proof.jkt()
    }

    /// The algorithm the proof was signed with.
    pub fn algorithm(&self) -> Algorithm {
        self.proof.algorithm()
    }

    /// The proof's `jti`.
    pub fn jti(&self) -> &str {
        self.proof.jti()
    }

    /// The proof's `iat`.
    pub fn issued_at(&self) -> SystemTime {
        self.proof.issued_at()
    }
}

/// Checks DPoP proofs: the twelve checks of RFC 9449 section 4.3, replay
/// detection (section 11.1) and server nonces (sections 8, 9 and 11.3).
///
/// [`Verifier::new`] accepts every [`Algorithm`], proofs issued up to 60
/// seconds ago or 10 seconds ahead (for client clocks that run fast),
/// remembers proofs in a [`MemoryReplayStore`], and asks for no nonce. The
/// `with_*` methods change that. An algorithm this crate adds later joins
/// the default in a minor version (0.x), not in a patch release.
pub struct Verifier<R = MemoryReplayStore, N = NoNonce> {
    algorithms: Vec<Algorithm>,
    max_age: Duration,
    leeway: Duration,
    clock: Option<Clock>,
    replay_store: R,
    nonce_policy: N,
}

impl Verifier {
    /// How long after its `iat` a proof is accepted by default.
    pub const DEFAULT_MAX_AGE: Duration = Duration::from_secs(60);
    /// How far ahead of the server's clock `iat` may be by default.
    pub const DEFAULT_LEEWAY: Duration = Duration::from_secs(10);

    /// A verifier with the defaults above.
    pub fn new() -> Self {
        Self {
            algorithms: Algorithm::all().to_vec(),
            max_age: Self::DEFAULT_MAX_AGE,
            leeway: Self::DEFAULT_LEEWAY,
            clock: None,
            replay_store: MemoryReplayStore::new(),
            nonce_policy: NoNonce,
        }
    }
}

impl Default for Verifier {
    fn default() -> Self {
        Self::new()
    }
}

impl<R, N> Verifier<R, N> {
    /// Accepts only these algorithms (RFC 9449 section 4.3, check 5: "is
    /// supported by the application, and is acceptable per local policy").
    /// The order is kept for [`Verifier::algorithms`]; with none, every
    /// proof is refused.
    pub fn with_algorithms<I: IntoIterator<Item = Algorithm>>(mut self, algorithms: I) -> Self {
        self.algorithms.clear();
        for alg in algorithms {
            if !self.algorithms.contains(&alg) {
                self.algorithms.push(alg);
            }
        }
        self
    }

    /// Accepts proofs for `max_age` after their `iat` (RFC 9449 section
    /// 11.1: "preferably only for a relatively brief period on the order of
    /// seconds or minutes"). The replay store keeps each proof that long.
    pub fn with_max_age(mut self, max_age: Duration) -> Self {
        self.max_age = max_age;
        self
    }

    /// Accepts an `iat` up to `leeway` ahead of the server's clock, for
    /// clients whose clocks run fast (RFC 9449 section 11.1).
    pub fn with_leeway(mut self, leeway: Duration) -> Self {
        self.leeway = leeway;
        self
    }

    /// Uses `clock` instead of the system clock, for tests or a corrected
    /// time source.
    pub fn with_clock<F>(mut self, clock: F) -> Self
    where
        F: Fn() -> SystemTime + Send + Sync + 'static,
    {
        self.clock = Some(Arc::new(clock));
        self
    }

    /// Records proofs in `store` instead.
    pub fn with_replay_store<S: ReplayStore>(self, store: S) -> Verifier<S, N> {
        Verifier {
            algorithms: self.algorithms,
            max_age: self.max_age,
            leeway: self.leeway,
            clock: self.clock,
            replay_store: store,
            nonce_policy: self.nonce_policy,
        }
    }

    /// Asks `policy` about nonces instead.
    pub fn with_nonce_policy<P: NoncePolicy>(self, policy: P) -> Verifier<R, P> {
        Verifier {
            algorithms: self.algorithms,
            max_age: self.max_age,
            leeway: self.leeway,
            clock: self.clock,
            replay_store: self.replay_store,
            nonce_policy: policy,
        }
    }

    /// The accepted algorithms, for the `algs` parameter of a
    /// `WWW-Authenticate: DPoP` challenge (RFC 9449 section 7.1) and
    /// `dpop_signing_alg_values_supported` (section 5.1).
    pub fn algorithms(&self) -> &[Algorithm] {
        &self.algorithms
    }

    /// The replay store.
    pub fn replay_store(&self) -> &R {
        &self.replay_store
    }

    /// The nonce policy, to issue nonces ahead of time with
    /// [`HmacNonces::issue`], say.
    pub fn nonce_policy(&self) -> &N {
        &self.nonce_policy
    }

    /// The verifier's current time.
    pub fn now(&self) -> SystemTime {
        self.clock.as_ref().map_or_else(SystemTime::now, |c| c())
    }
}

impl<R: ReplayStore, N: NoncePolicy> Verifier<R, N> {
    /// Checks the DPoP proof of `request` and records it: [`Verifier::check`]
    /// then [`Verifier::record`].
    ///
    /// The checks of RFC 9449 section 4.3 run first, then the nonce
    /// policy, and only then is the proof recorded in the replay store, so
    /// the store fills only with proofs that passed everything else.
    ///
    /// At a protected resource, where the access token is checked first,
    /// that is enough. At a token endpoint any key passes, so anyone can
    /// fill the store with valid proofs; check the proof, validate the
    /// client and the grant, and only then record it.
    pub async fn verify(&self, request: &Request<'_>) -> Result<VerifiedProof, VerifyError> {
        let checked = self.check(request).await?;
        self.record(checked).await
    }

    /// Checks the DPoP proof of `request`, as [`Verifier::verify`] does, but
    /// does not record it in the replay store: the proof is not yet safe
    /// from replay. Pass the result to [`Verifier::record`] once the rest
    /// of the request is valid.
    pub async fn check(&self, request: &Request<'_>) -> Result<CheckedProof, VerifyError> {
        let now = self.now();
        let htu = syntax::normalize_htu(request.uri)
            .filter(|_| !syntax::has_dot_segment(request.uri))
            .ok_or(VerifyError::InvalidRequestUri)?;
        // Check 1: not more than one DPoP header.
        let proof = match request.proof {
            Proofs::Missing => return Err(VerifyError::InvalidProof(ProofError::Missing)),
            Proofs::One(proof) => proof,
            Proofs::Multiple => return Err(VerifyError::InvalidProof(ProofError::MultipleHeaders)),
        };
        let checked = self.check_proof(proof, request, &htu, now)?;

        // Check 10: the nonce, if the server provides them.
        let outcome = self
            .nonce_policy
            .check(NonceRequest {
                nonce: checked.nonce.as_deref(),
                jkt: &checked.jkt,
                htm: request.method,
                htu: &htu,
                now,
            })
            .await
            .map_err(VerifyError::Unavailable)?;
        let next_nonce = match outcome {
            NonceOutcome::Accept { next } => next,
            NonceOutcome::UseNonce { nonce } => {
                return Err(VerifyError::UseNonce(valid_nonce(nonce)?));
            }
        };
        let next_nonce = next_nonce.map(valid_nonce).transpose()?;

        // Section 11.1: each proof once, for as long as it is accepted.
        // A second more, so a proof at the edge of the window is still
        // recorded. Without a representable end, keep it until 2106.
        let expires_at = checked
            .issued_at
            .checked_add(self.max_age.saturating_add(Duration::from_secs(1)))
            .unwrap_or(UNIX_EPOCH + Duration::from_secs(u64::from(u32::MAX)));
        Ok(CheckedProof {
            proof: VerifiedProof {
                jkt: checked.jkt,
                algorithm: checked.algorithm,
                jti: checked.jti,
                issued_at: checked.issued_at,
                next_nonce,
            },
            htu,
            expires_at,
        })
    }

    /// Records a proof from [`Verifier::check`] in the replay store (RFC
    /// 9449 section 11.1), refusing it if a proof with the same `jti` and
    /// `htu` is already there. A proof recorded more than a second after
    /// its window closed is refused as [`ProofError::Expired`], since its
    /// replay entry would expire at once.
    pub async fn record(&self, checked: CheckedProof) -> Result<VerifiedProof, VerifyError> {
        let now = self.now();
        // Section 11.1: the entry has to outlive the window in which the
        // proof is accepted. Once it would be expired already, a copy
        // checked in time could no longer be told apart.
        if now >= checked.expires_at {
            return Err(VerifyError::InvalidProof(ProofError::Expired));
        }
        let entry = ReplayEntry::new(&checked.htu, checked.proof.jti(), checked.expires_at, now);
        if !self
            .replay_store
            .insert(entry)
            .await
            .map_err(VerifyError::Unavailable)?
        {
            return Err(VerifyError::InvalidProof(ProofError::Replayed));
        }
        Ok(checked.proof)
    }

    /// The checks that need no storage: 2 to 9, 11 and 12.
    fn check_proof(
        &self,
        proof: &str,
        request: &Request<'_>,
        htu: &str,
        now: SystemTime,
    ) -> Result<Checked, VerifyError> {
        use ProofError::*;
        let invalid = VerifyError::InvalidProof;

        // Check 2: a single well-formed JWT, in the JWS compact
        // serialization (RFC 7515 section 7.1).
        if proof.len() > MAX_PROOF_LEN {
            return Err(invalid(Malformed));
        }
        let mut parts = proof.split('.');
        let (Some(header_b64), Some(claims_b64), Some(signature_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(invalid(Malformed));
        };
        let header = decode_object(header_b64).ok_or(invalid(Malformed))?;
        let claims = decode_object(claims_b64).ok_or(invalid(Malformed))?;
        let signature =
            Base64UrlUnpadded::decode_vec(signature_b64).map_err(|_| invalid(Malformed))?;

        // Check 4: `typ` is `dpop+jwt`. Media types are case-insensitive,
        // and `application/` may be left out (RFC 7515 section 4.1.9).
        let typ = header.get("typ").and_then(Value::as_str).unwrap_or("");
        let typ = match typ.get(..12) {
            Some(prefix) if prefix.eq_ignore_ascii_case("application/") => &typ[12..],
            _ => typ,
        };
        if !typ.eq_ignore_ascii_case("dpop+jwt") {
            return Err(invalid(InvalidType));
        }
        // RFC 7515 section 4.1.11: extensions listed in `crit` must be
        // understood, and this verifier understands none.
        if header.contains_key("crit") {
            return Err(invalid(UnsupportedCritical));
        }

        // Check 5: a registered asymmetric algorithm, not `none`, supported
        // and allowed here.
        let algorithm = header
            .get("alg")
            .and_then(Value::as_str)
            .and_then(Algorithm::from_name)
            .filter(|alg| self.algorithms.contains(alg))
            .ok_or(invalid(UnsupportedAlgorithm))?;

        // Check 7: no private key in `jwk`, read from the raw JSON.
        let jwk = header
            .get("jwk")
            .and_then(Value::as_object)
            .ok_or(invalid(InvalidKey))?;
        if jwk::has_private_members(jwk) {
            return Err(invalid(PrivateKey));
        }
        let key = jwk::PublicKey::parse(jwk, algorithm).map_err(invalid)?;

        // Check 6: the signature verifies with `jwk`.
        let signing_input = &proof[..header_b64.len() + 1 + claims_b64.len()];
        if !key.verify(algorithm, signing_input.as_bytes(), &signature) {
            return Err(invalid(InvalidSignature));
        }

        // Check 3: the claims of section 4.2.
        let string_claim = |name: &'static str| {
            claims
                .get(name)
                .and_then(Value::as_str)
                .ok_or(invalid(MissingClaim(name)))
        };
        let jti = string_claim("jti")?;
        let htm = string_claim("htm")?;
        let claimed_htu = string_claim("htu")?;
        let issued_at = claims
            .get("iat")
            .and_then(numeric_date)
            .ok_or(invalid(MissingClaim("iat")))?;
        if jti.is_empty() || jti.len() > MAX_JTI_LEN {
            return Err(invalid(InvalidJti));
        }

        // Check 8: methods are case-sensitive (RFC 9110 section 9.1).
        if htm != request.method {
            return Err(invalid(MethodMismatch));
        }
        // Check 9, after the normalization section 4.3 recommends.
        if syntax::normalize_htu(claimed_htu).as_deref() != Some(htu) {
            return Err(invalid(UriMismatch));
        }
        // Check 11 and section 11.1: within the accepted window.
        // A bound past the end of `SystemTime` is no bound.
        if now
            .checked_add(self.leeway)
            .is_some_and(|latest| issued_at > latest)
        {
            return Err(invalid(IssuedInFuture));
        }
        if issued_at
            .checked_add(self.max_age)
            .is_some_and(|end| end < now)
        {
            return Err(invalid(Expired));
        }

        // Check 12: the token's hash, then the key the token is bound to.
        if let Some((access_token, bound_jkt)) = request.access_token {
            if claims.get("ath").and_then(Value::as_str) != Some(&key::ath(access_token)) {
                return Err(invalid(AccessTokenHashMismatch));
            }
            if key.jkt != bound_jkt {
                return Err(VerifyError::KeyMismatch);
            }
        }

        Ok(Checked {
            jkt: key.jkt,
            algorithm,
            jti: jti.to_owned(),
            issued_at,
            nonce: claims
                .get("nonce")
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
    }
}

impl<R: fmt::Debug, N: fmt::Debug> fmt::Debug for Verifier<R, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier")
            .field("algorithms", &self.algorithms)
            .field("max_age", &self.max_age)
            .field("leeway", &self.leeway)
            .field("replay_store", &self.replay_store)
            .field("nonce_policy", &self.nonce_policy)
            .finish_non_exhaustive()
    }
}

/// What the storage-free checks found.
struct Checked {
    jkt: String,
    algorithm: Algorithm,
    jti: String,
    issued_at: SystemTime,
    nonce: Option<String>,
}

/// A JWS header or JWT claims set: base64url JSON that is an object. A
/// duplicate member keeps its last value, which RFC 7515 section 4 and RFC
/// 7519 section 4 allow.
fn decode_object(part: &str) -> Option<Map<String, Value>> {
    let bytes = Base64UrlUnpadded::decode_vec(part).ok()?;
    match serde_json::from_slice(&bytes).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

/// A NumericDate (RFC 7519 section 2): seconds since the epoch, maybe
/// with a fraction.
fn numeric_date(value: &Value) -> Option<SystemTime> {
    let secs = match value.as_u64() {
        Some(secs) => Duration::from_secs(secs),
        None => Duration::try_from_secs_f64(value.as_f64()?).ok()?,
    };
    UNIX_EPOCH.checked_add(secs)
}

/// A nonce from the policy, if it has the syntax of RFC 9449 section 8.1;
/// anything else could not go in a `DPoP-Nonce` header.
fn valid_nonce(nonce: String) -> Result<String, VerifyError> {
    if syntax::is_nonce(&nonce) {
        Ok(nonce)
    } else {
        Err(VerifyError::Unavailable(
            "the nonce policy returned a nonce without the syntax of RFC 9449 section 8.1".into(),
        ))
    }
}
