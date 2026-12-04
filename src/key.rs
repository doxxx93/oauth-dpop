use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64ct::{Base64UrlUnpadded, Encoding};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::Generate;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use serde_json::json;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, syntax};

type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// A DPoP key pair: the private key that signs DPoP proofs and its public
/// JWK, which the proofs carry and the server binds tokens to.
///
/// Only ES256 (ECDSA with P-256 and SHA-256) is supported for now.
///
/// The key must outlive every token bound to it: a client that loses the
/// key loses the tokens. Where the key is kept between runs is up to the
/// application; [`DpopKey::to_pkcs8_pem`] and [`DpopKey::from_pkcs8_pem`]
/// move it in and out.
///
/// ```
/// use oauth_dpop::DpopKey;
///
/// let key = DpopKey::generate()?;
/// let proof = key.proof("POST", "https://server.example.com/token", None, None)?;
/// assert_eq!(proof.split('.').count(), 3);
/// # Ok::<(), oauth_dpop::Error>(())
/// ```
#[derive(Clone)]
pub struct DpopKey {
    signing_key: SigningKey,
    /// The public JWK members, base64url: `x` and `y` of the P-256 point.
    x: String,
    y: String,
    clock: Option<Clock>,
}

impl DpopKey {
    /// Generates a new key with the operating system's random number
    /// generator.
    ///
    /// RFC 9449 section 10: `dpop_jkt` "only provides similar protections
    /// when a unique DPoP key is used for each authorization request".
    pub fn generate() -> Result<Self, Error> {
        let signing_key = SigningKey::try_generate().map_err(|_| Error::Random)?;
        Ok(Self::from_signing_key(signing_key))
    }

    /// Loads a P-256 private key from PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`),
    /// as written by [`DpopKey::to_pkcs8_pem`] or by
    /// `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256`.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, Error> {
        let signing_key = SigningKey::from_pkcs8_pem(pem).map_err(|_| Error::InvalidKey)?;
        Ok(Self::from_signing_key(signing_key))
    }

    /// Writes the private key as PKCS#8 PEM.
    pub fn to_pkcs8_pem(&self) -> Zeroizing<String> {
        self.signing_key
            .to_pkcs8_pem(LineEnding::LF)
            .expect("a P-256 key always encodes as PKCS#8")
    }

    fn from_signing_key(signing_key: SigningKey) -> Self {
        let point = signing_key.verifying_key().to_sec1_point(false);
        let x = Base64UrlUnpadded::encode_string(point.x().expect("uncompressed point has x"));
        let y = Base64UrlUnpadded::encode_string(point.y().expect("uncompressed point has y"));
        Self {
            signing_key,
            x,
            y,
            clock: None,
        }
    }

    /// Uses `clock` instead of the system clock for the `iat` claim of new
    /// proofs.
    ///
    /// Servers reject proofs whose `iat` is outside a short window around
    /// their own time (RFC 9449 section 11.1), so a client whose clock is
    /// off can correct it here. Tests can pin it.
    ///
    /// ```
    /// use std::time::{Duration, UNIX_EPOCH};
    /// use oauth_dpop::DpopKey;
    ///
    /// let key = DpopKey::generate()?
    ///     .with_clock(|| UNIX_EPOCH + Duration::from_secs(1_562_262_616));
    /// # Ok::<(), oauth_dpop::Error>(())
    /// ```
    pub fn with_clock<F>(mut self, clock: F) -> Self
    where
        F: Fn() -> SystemTime + Send + Sync + 'static,
    {
        self.clock = Some(Arc::new(clock));
        self
    }

    /// The JWS algorithm of this key's proofs: `ES256`.
    pub fn algorithm(&self) -> &'static str {
        "ES256"
    }

    /// The public key as a JWK (RFC 7517), as JSON.
    pub fn public_jwk(&self) -> String {
        // The required members in lexicographic order and without
        // whitespace, which is also the RFC 7638 thumbprint input.
        format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            self.x, self.y
        )
    }

    /// The JWK SHA-256 thumbprint of the public key (RFC 7638), base64url
    /// without padding.
    ///
    /// This is the value of the `dpop_jkt` authorization request parameter
    /// (RFC 9449 section 10) and of the `jkt` confirmation member that
    /// servers put in DPoP-bound access tokens (RFC 9449 section 6.1).
    pub fn jkt(&self) -> String {
        jwk_thumbprint(&self.x, &self.y)
    }

    /// Creates a DPoP proof for one HTTP request (RFC 9449 section 4.2):
    /// the value of its `DPoP` header.
    ///
    /// - `method` is the request method, such as `POST`. It goes in `htm`
    ///   as given; HTTP methods are case-sensitive.
    /// - `uri` is the absolute `http` or `https` request URI, as the HTTP
    ///   client will send it; pass a serialized URL such as
    ///   `url::Url::as_str()`. Its user information, query and fragment are
    ///   dropped for `htu`; scheme and host are kept as given. Characters
    ///   RFC 3986 does not allow in a URI (spaces, `\`, non-ASCII) are
    ///   refused, since HTTP clients would rewrite them.
    /// - `access_token` is the access token sent with the request to a
    ///   protected resource (RFC 9449 section 7). Its hash goes in `ath`.
    ///   Leave it out for requests to the token endpoint.
    /// - `nonce` is the latest `DPoP-Nonce` the server sent, if any
    ///   (RFC 9449 sections 8 and 9).
    ///
    /// Every call makes a new proof with a fresh random `jti`, and `iat`
    /// from the clock (see [`DpopKey::with_clock`]).
    pub fn proof(
        &self,
        method: &str,
        uri: &str,
        access_token: Option<&str>,
        nonce: Option<&str>,
    ) -> Result<String, Error> {
        if !syntax::is_method(method) {
            return Err(Error::InvalidMethod);
        }
        let htu = syntax::htu(uri)?;
        if access_token.is_some_and(|t| !syntax::is_token68(t)) {
            return Err(Error::InvalidAccessToken);
        }
        if nonce.is_some_and(|n| !syntax::is_nonce(n)) {
            return Err(Error::InvalidNonce);
        }

        let header = format!(
            r#"{{"typ":"dpop+jwt","alg":"ES256","jwk":{}}}"#,
            self.public_jwk()
        );

        let mut claims = json!({
            "jti": jti()?,
            "htm": method,
            "htu": htu,
            "iat": self.now(),
        });
        if let Some(token) = access_token {
            claims["ath"] = ath(token).into();
        }
        if let Some(nonce) = nonce {
            claims["nonce"] = nonce.into();
        }

        let mut jws = Base64UrlUnpadded::encode_string(header.as_bytes());
        jws.push('.');
        jws.push_str(&Base64UrlUnpadded::encode_string(
            claims.to_string().as_bytes(),
        ));
        // RFC 7518 section 3.4: the ES256 signature is R || S, 64 bytes.
        let signature: Signature = self.signing_key.sign(jws.as_bytes());
        jws.push('.');
        jws.push_str(&Base64UrlUnpadded::encode_string(&signature.to_bytes()));
        Ok(jws)
    }

    fn now(&self) -> u64 {
        let now = self.clock.as_ref().map_or_else(SystemTime::now, |c| c());
        now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
    }
}

impl fmt::Debug for DpopKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpopKey")
            .field("alg", &self.algorithm())
            .field("jkt", &self.jkt())
            .finish_non_exhaustive()
    }
}

fn jwk_thumbprint(x: &str, y: &str) -> String {
    // RFC 7638 section 3.2: the required EC members `crv`, `kty`, `x`, `y`
    // in lexicographic order, no whitespace.
    let input = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    Base64UrlUnpadded::encode_string(&Sha256::digest(input.as_bytes()))
}

/// RFC 9449 section 4.2: `ath` is the base64url SHA-256 hash of the ASCII
/// access token.
pub(crate) fn ath(access_token: &str) -> String {
    Base64UrlUnpadded::encode_string(&Sha256::digest(access_token.as_bytes()))
}

/// RFC 9449 section 4.2: `jti` needs "at least 96 bits of pseudorandom
/// data". 128 bits, base64url.
fn jti() -> Result<String, Error> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
    Ok(Base64UrlUnpadded::encode_string(&bytes))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use serde_json::Value;

    use super::*;

    /// The public key of the RFC 9449 examples (figure 4).
    const RFC_X: &str = "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs";
    const RFC_Y: &str = "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA";

    fn decode_part(part: &str) -> Value {
        serde_json::from_slice(&Base64UrlUnpadded::decode_vec(part).unwrap()).unwrap()
    }

    #[test]
    fn thumbprint_of_rfc_example_key() {
        // RFC 9449 section 6.1: "The jkt value in these examples is the
        // hash of the public key in the DPoP proofs in the examples in
        // Section 5" (figures 8 and 9).
        assert_eq!(
            jwk_thumbprint(RFC_X, RFC_Y),
            "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
        );
    }

    #[test]
    fn ath_of_rfc_example_token() {
        // RFC 9449 figure 14: ath for figure 13's access token.
        assert_eq!(
            ath("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"),
            "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo"
        );
    }

    #[test]
    fn proof_has_rfc_header_and_claims() {
        let key = DpopKey::generate()
            .unwrap()
            .with_clock(|| UNIX_EPOCH + Duration::from_secs(1_562_262_616));
        let proof = key
            .proof("POST", "https://server.example.com/token?x=1#y", None, None)
            .unwrap();
        let parts: Vec<&str> = proof.split('.').collect();
        assert_eq!(parts.len(), 3);

        // RFC 9449 section 4.2: typ, alg and a public jwk.
        let header = decode_part(parts[0]);
        assert_eq!(header["typ"], "dpop+jwt");
        assert_eq!(header["alg"], "ES256");
        let jwk: Value = serde_json::from_str(&key.public_jwk()).unwrap();
        assert_eq!(header["jwk"], jwk);
        assert!(header["jwk"].get("d").is_none());

        let claims = decode_part(parts[1]);
        assert_eq!(claims["htm"], "POST");
        assert_eq!(claims["htu"], "https://server.example.com/token");
        assert_eq!(claims["iat"], 1_562_262_616);
        assert_eq!(
            Base64UrlUnpadded::decode_vec(claims["jti"].as_str().unwrap())
                .unwrap()
                .len(),
            16
        );
        assert!(claims.get("ath").is_none());
        assert!(claims.get("nonce").is_none());

        let verifying_key = VerifyingKey::from(&key.signing_key);
        let signature =
            Signature::from_slice(&Base64UrlUnpadded::decode_vec(parts[2]).unwrap()).unwrap();
        let signing_input = &proof[..parts[0].len() + 1 + parts[1].len()];
        verifying_key
            .verify(signing_input.as_bytes(), &signature)
            .unwrap();
    }

    #[test]
    fn proof_carries_ath_and_nonce() {
        let key = DpopKey::generate().unwrap();
        let proof = key
            .proof(
                "GET",
                "https://resource.example.org/protectedresource",
                Some("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"),
                Some("eyJ7S_zG.eyJH0-Z.HX4w-7v"),
            )
            .unwrap();
        let claims = decode_part(proof.split('.').nth(1).unwrap());
        assert_eq!(claims["ath"], "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo");
        assert_eq!(claims["nonce"], "eyJ7S_zG.eyJH0-Z.HX4w-7v");
    }

    #[test]
    fn every_proof_has_a_new_jti() {
        let key = DpopKey::generate().unwrap();
        let jti = |p: String| decode_part(p.split('.').nth(1).unwrap())["jti"].clone();
        let a = jti(key.proof("GET", "https://a.example/", None, None).unwrap());
        let b = jti(key.proof("GET", "https://a.example/", None, None).unwrap());
        assert_ne!(a, b);
    }

    #[test]
    fn proof_rejects_bad_input() {
        let key = DpopKey::generate().unwrap();
        let uri = "https://server.example.com/token";
        assert_eq!(key.proof("", uri, None, None), Err(Error::InvalidMethod));
        assert_eq!(
            key.proof("POST", "/token", None, None),
            Err(Error::InvalidUri)
        );
        assert_eq!(
            key.proof("GET", uri, Some("a b"), None),
            Err(Error::InvalidAccessToken)
        );
        assert_eq!(
            key.proof("GET", uri, None, Some("a\"b")),
            Err(Error::InvalidNonce)
        );
    }

    #[test]
    fn pem_round_trip_keeps_the_key() {
        let key = DpopKey::generate().unwrap();
        let pem = key.to_pkcs8_pem();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
        let loaded = DpopKey::from_pkcs8_pem(&pem).unwrap();
        assert_eq!(loaded.jkt(), key.jkt());
        assert_eq!(loaded.public_jwk(), key.public_jwk());
    }

    #[test]
    fn from_pkcs8_pem_rejects_other_input() {
        assert_eq!(
            DpopKey::from_pkcs8_pem("not a key").unwrap_err(),
            Error::InvalidKey
        );
    }

    #[test]
    fn debug_does_not_print_the_private_key() {
        let key = DpopKey::generate().unwrap();
        let debug = format!("{key:?}");
        assert!(debug.contains(&key.jkt()));
        assert!(!debug.contains("signing_key"));
    }
}
