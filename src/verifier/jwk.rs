//! The public key in a proof's `jwk` header (RFC 7517), its RFC 7638
//! thumbprint, and signature verification for each [`Algorithm`].

use base64ct::{Base64UrlUnpadded, Encoding};
use p256::ecdsa::signature::Verifier as _;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256, Sha384, Sha512};

use super::{Algorithm, ProofError};

/// RSA moduli smaller than this are refused: "A key of size 2048 bits or
/// larger MUST be used with these algorithms" (RFC 7518 sections 3.3 and
/// 3.5).
const RSA_MIN_BITS: usize = 2048;
/// RSA moduli larger than this are refused. The client chooses the key, so
/// without a cap anyone could make the server verify with huge keys.
const RSA_MAX_BITS: usize = 4096;

/// JWK members that hold private key material: `d` (EC, OKP and RSA), the
/// other RSA private members (RFC 7518 section 6.3.2), and `k` (symmetric
/// keys, RFC 7518 section 6.4).
const PRIVATE_MEMBERS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// RFC 9449 section 4.3, check 7: whether the JWK contains a private key.
/// This reads the raw JSON object, so members a typed parser would ignore
/// are seen too.
pub(super) fn has_private_members(jwk: &Map<String, Value>) -> bool {
    PRIVATE_MEMBERS.iter().any(|m| jwk.contains_key(*m))
}

/// A public key from a `jwk` header and its JWK SHA-256 thumbprint.
pub(super) struct PublicKey {
    key: Key,
    /// RFC 7638 thumbprint, base64url: the `jkt` (RFC 9449 section 6.1).
    pub(super) jkt: String,
}

enum Key {
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    P521(p521::ecdsa::VerifyingKey),
    Rsa(rsa::PublicKey),
    Ed25519(ed25519_dalek::VerifyingKey),
}

impl PublicKey {
    /// Reads `jwk` as a key for `alg`: the key type and curve must be the
    /// ones `alg` uses.
    pub(super) fn parse(jwk: &Map<String, Value>, alg: Algorithm) -> Result<Self, ProofError> {
        match alg {
            Algorithm::Es256 => {
                let (x, y, jkt) = ec_coordinates(jwk, "P-256", 32)?;
                let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1(&x, &y))
                    .map_err(|_| ProofError::InvalidKey)?;
                Ok(Self {
                    key: Key::P256(key),
                    jkt,
                })
            }
            Algorithm::Es384 => {
                let (x, y, jkt) = ec_coordinates(jwk, "P-384", 48)?;
                let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1(&x, &y))
                    .map_err(|_| ProofError::InvalidKey)?;
                Ok(Self {
                    key: Key::P384(key),
                    jkt,
                })
            }
            Algorithm::Es512 => {
                // P-521 coordinates are 66 octets (RFC 7518 section 6.2.1.2).
                let (x, y, jkt) = ec_coordinates(jwk, "P-521", 66)?;
                let key = p521::ecdsa::VerifyingKey::from_sec1_bytes(&sec1(&x, &y))
                    .map_err(|_| ProofError::InvalidKey)?;
                Ok(Self {
                    key: Key::P521(key),
                    jkt,
                })
            }
            Algorithm::Ps256
            | Algorithm::Ps384
            | Algorithm::Ps512
            | Algorithm::Rs256
            | Algorithm::Rs384
            | Algorithm::Rs512 => Self::parse_rsa(jwk),
            Algorithm::Ed25519 | Algorithm::EdDsa => Self::parse_ed25519(jwk),
        }
    }

    fn parse_rsa(jwk: &Map<String, Value>) -> Result<Self, ProofError> {
        if member(jwk, "kty")? != "RSA" {
            return Err(ProofError::InvalidKey);
        }
        let (n_b64, n) = uint_member(jwk, "n")?;
        let (e_b64, e) = uint_member(jwk, "e")?;
        let key = rsa::PublicKey::new_with_size_limits(
            rsa::BoxedUint::from_be_slice_vartime(&n),
            rsa::BoxedUint::from_be_slice_vartime(&e),
            RSA_MIN_BITS..=RSA_MAX_BITS,
        )
        .map_err(|_| ProofError::InvalidKey)?;
        // RFC 7638 section 3.2: `e`, `kty`, `n` in lexicographic order.
        let jkt = thumbprint(&format!(r#"{{"e":"{e_b64}","kty":"RSA","n":"{n_b64}"}}"#));
        Ok(Self {
            key: Key::Rsa(key),
            jkt,
        })
    }

    fn parse_ed25519(jwk: &Map<String, Value>) -> Result<Self, ProofError> {
        // RFC 8037 section 2: an OKP key with `crv` and `x`.
        if member(jwk, "kty")? != "OKP" {
            return Err(ProofError::InvalidKey);
        }
        let crv = member(jwk, "crv")?;
        if crv != "Ed25519" {
            // Ed448 under `EdDSA`.
            return Err(ProofError::UnsupportedAlgorithm);
        }
        let x_b64 = member(jwk, "x")?;
        let x: [u8; 32] = decode(x_b64)?
            .try_into()
            .map_err(|_| ProofError::InvalidKey)?;
        let key =
            ed25519_dalek::VerifyingKey::from_bytes(&x).map_err(|_| ProofError::InvalidKey)?;
        // RFC 8037 section 2 and RFC 7638 section 3.2: `crv`, `kty`, `x`.
        let jkt = thumbprint(&format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x_b64}"}}"#));
        Ok(Self {
            key: Key::Ed25519(key),
            jkt,
        })
    }

    /// RFC 9449 section 4.3, check 6: whether `signature` (the third part
    /// of the compact JWS, decoded) signs `message` under `alg`.
    pub(super) fn verify(&self, alg: Algorithm, message: &[u8], signature: &[u8]) -> bool {
        use rsa::{pkcs1v15, pss};

        match (&self.key, alg) {
            // RFC 7518 section 3.4: the signature is R || S.
            (Key::P256(key), Algorithm::Es256) => p256::ecdsa::Signature::from_slice(signature)
                .is_ok_and(|s| key.verify(message, &s).is_ok()),
            (Key::P384(key), Algorithm::Es384) => p384::ecdsa::Signature::from_slice(signature)
                .is_ok_and(|s| key.verify(message, &s).is_ok()),
            (Key::P521(key), Algorithm::Es512) => p521::ecdsa::Signature::from_slice(signature)
                .is_ok_and(|s| key.verify(message, &s).is_ok()),
            (Key::Rsa(key), Algorithm::Rs256) => {
                verify_rsa::<pkcs1v15::VerifyingKey<Sha256>, pkcs1v15::Signature>(
                    pkcs1v15::VerifyingKey::new(key.clone()),
                    message,
                    signature,
                )
            }
            (Key::Rsa(key), Algorithm::Rs384) => {
                verify_rsa::<pkcs1v15::VerifyingKey<Sha384>, pkcs1v15::Signature>(
                    pkcs1v15::VerifyingKey::new(key.clone()),
                    message,
                    signature,
                )
            }
            (Key::Rsa(key), Algorithm::Rs512) => {
                verify_rsa::<pkcs1v15::VerifyingKey<Sha512>, pkcs1v15::Signature>(
                    pkcs1v15::VerifyingKey::new(key.clone()),
                    message,
                    signature,
                )
            }
            // RFC 7518 section 3.5: MGF1 with the same hash, and a salt as
            // long as the hash output, which `pss::VerifyingKey::new` uses.
            (Key::Rsa(key), Algorithm::Ps256) => {
                verify_rsa::<pss::VerifyingKey<Sha256>, pss::Signature>(
                    pss::VerifyingKey::new(key.clone()),
                    message,
                    signature,
                )
            }
            (Key::Rsa(key), Algorithm::Ps384) => {
                verify_rsa::<pss::VerifyingKey<Sha384>, pss::Signature>(
                    pss::VerifyingKey::new(key.clone()),
                    message,
                    signature,
                )
            }
            (Key::Rsa(key), Algorithm::Ps512) => {
                verify_rsa::<pss::VerifyingKey<Sha512>, pss::Signature>(
                    pss::VerifyingKey::new(key.clone()),
                    message,
                    signature,
                )
            }
            // `verify_strict` also refuses small-order keys and
            // non-canonical signatures.
            (Key::Ed25519(key), Algorithm::Ed25519 | Algorithm::EdDsa) => {
                ed25519_dalek::Signature::from_slice(signature)
                    .is_ok_and(|s| key.verify_strict(message, &s).is_ok())
            }
            _ => false,
        }
    }
}

fn verify_rsa<K, S>(key: K, message: &[u8], signature: &[u8]) -> bool
where
    K: p256::ecdsa::signature::Verifier<S>,
    S: for<'a> TryFrom<&'a [u8]>,
{
    S::try_from(signature).is_ok_and(|s| key.verify(message, &s).is_ok())
}

/// The `x` and `y` of an EC key on curve `crv`, decoded, each `size`
/// octets long (RFC 7518 sections 6.2.1.2 and 6.2.1.3: "the full size of a
/// coordinate for the curve"), and the key's thumbprint.
fn ec_coordinates(
    jwk: &Map<String, Value>,
    crv: &str,
    size: usize,
) -> Result<(Vec<u8>, Vec<u8>, String), ProofError> {
    if member(jwk, "kty")? != "EC" || member(jwk, "crv")? != crv {
        return Err(ProofError::InvalidKey);
    }
    let x_b64 = member(jwk, "x")?;
    let y_b64 = member(jwk, "y")?;
    let (x, y) = (decode(x_b64)?, decode(y_b64)?);
    if x.len() != size || y.len() != size {
        return Err(ProofError::InvalidKey);
    }
    // RFC 7638 section 3.2: `crv`, `kty`, `x`, `y` in lexicographic order.
    let jkt = thumbprint(&format!(
        r#"{{"crv":"{crv}","kty":"EC","x":"{x_b64}","y":"{y_b64}"}}"#
    ));
    Ok((x, y, jkt))
}

/// An uncompressed SEC1 point: `0x04 || x || y`.
fn sec1(x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut point = Vec::with_capacity(1 + x.len() + y.len());
    point.push(0x04);
    point.extend_from_slice(x);
    point.extend_from_slice(y);
    point
}

/// A `Base64urlUInt` member (RFC 7518 section 2), as given and decoded. The
/// value must use "the minimum number of octets needed to represent" it,
/// which also makes the thumbprint input unique (RFC 7638 section 3.3).
fn uint_member<'a>(
    jwk: &'a Map<String, Value>,
    name: &str,
) -> Result<(&'a str, Vec<u8>), ProofError> {
    let encoded = member(jwk, name)?;
    let bytes = decode(encoded)?;
    match bytes.first() {
        Some(0) | None => Err(ProofError::InvalidKey),
        Some(_) => Ok((encoded, bytes)),
    }
}

/// A string member of the JWK.
fn member<'a>(jwk: &'a Map<String, Value>, name: &str) -> Result<&'a str, ProofError> {
    jwk.get(name)
        .and_then(Value::as_str)
        .ok_or(ProofError::InvalidKey)
}

/// Base64url without padding. `base64ct` refuses padding and non-canonical
/// final characters, so each value has one encoding and the thumbprint
/// input made from the given strings is the canonical one.
fn decode(value: &str) -> Result<Vec<u8>, ProofError> {
    Base64UrlUnpadded::decode_vec(value).map_err(|_| ProofError::InvalidKey)
}

/// RFC 7638: the base64url SHA-256 hash of the canonical JWK JSON.
fn thumbprint(canonical_jwk: &str) -> String {
    Base64UrlUnpadded::encode_string(&Sha256::digest(canonical_jwk.as_bytes()))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn object(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            _ => panic!("not an object"),
        }
    }

    #[test]
    fn rfc_example_key_thumbprint() {
        // RFC 9449 figure 4's key; section 6.1 and figure 8 give its jkt.
        let jwk = object(json!({
            "kty": "EC",
            "x": "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
            "y": "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA",
            "crv": "P-256",
        }));
        let key = PublicKey::parse(&jwk, Algorithm::Es256).ok().unwrap();
        assert_eq!(key.jkt, "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I");
    }

    #[test]
    fn rfc_7638_rsa_thumbprint() {
        // RFC 7638 section 3.1, the example RSA key and its thumbprint.
        let jwk = object(json!({
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
            "alg": "RS256",
            "kid": "2011-04-29",
        }));
        let key = PublicKey::parse(&jwk, Algorithm::Rs256).ok().unwrap();
        assert_eq!(key.jkt, "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
    }

    #[test]
    fn rfc_8037_ed25519_thumbprint() {
        // RFC 8037 appendix A.2 and A.3: the public key and its thumbprint.
        let jwk = object(json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
        }));
        let key = PublicKey::parse(&jwk, Algorithm::Ed25519).ok().unwrap();
        assert_eq!(key.jkt, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
    }

    #[test]
    fn key_type_must_match_the_algorithm() {
        let ec = object(json!({
            "kty": "EC",
            "x": "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
            "y": "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA",
            "crv": "P-256",
        }));
        for alg in [Algorithm::Es384, Algorithm::Es512, Algorithm::Rs256] {
            assert!(
                matches!(PublicKey::parse(&ec, alg), Err(ProofError::InvalidKey)),
                "{alg}"
            );
        }
        let ed448 = object(json!({"kty": "OKP", "crv": "Ed448", "x": "AAAA"}));
        assert!(matches!(
            PublicKey::parse(&ed448, Algorithm::EdDsa),
            Err(ProofError::UnsupportedAlgorithm)
        ));
    }

    #[test]
    fn ec_coordinates_must_be_full_size_and_on_the_curve() {
        // A 31-octet x (the leading zero dropped).
        let short = object(json!({
            "kty": "EC",
            "x": Base64UrlUnpadded::encode_string(&[1u8; 31]),
            "y": "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA",
            "crv": "P-256",
        }));
        assert!(PublicKey::parse(&short, Algorithm::Es256).is_err());
        let off_curve = object(json!({
            "kty": "EC",
            "x": Base64UrlUnpadded::encode_string(&[1u8; 32]),
            "y": Base64UrlUnpadded::encode_string(&[2u8; 32]),
            "crv": "P-256",
        }));
        assert!(PublicKey::parse(&off_curve, Algorithm::Es256).is_err());
    }

    #[test]
    fn rsa_uints_must_be_minimal_and_sized() {
        let n = Base64UrlUnpadded::encode_string(&[0xc5; 256]);
        let ok = object(json!({"kty": "RSA", "n": n, "e": "AQAB"}));
        assert!(PublicKey::parse(&ok, Algorithm::Rs256).is_ok());
        // A leading zero octet (RFC 7518 section 2, Base64urlUInt).
        let mut padded = vec![0];
        padded.extend([0xc5; 256]);
        let padded = object(json!({
            "kty": "RSA",
            "n": Base64UrlUnpadded::encode_string(&padded),
            "e": "AQAB",
        }));
        assert!(PublicKey::parse(&padded, Algorithm::Rs256).is_err());
        // 1024 bits (RFC 7518 section 3.3) and 8192 bits (the cap).
        for size in [128, 1024] {
            let jwk = object(json!({
                "kty": "RSA",
                "n": Base64UrlUnpadded::encode_string(&vec![0xc5; size]),
                "e": "AQAB",
            }));
            assert!(PublicKey::parse(&jwk, Algorithm::Rs256).is_err(), "{size}");
        }
    }

    #[test]
    fn private_members_are_found() {
        // RFC 9449 section 4.3, check 7.
        for member in PRIVATE_MEMBERS {
            let mut jwk = object(json!({"kty": "EC"}));
            jwk.insert((*member).to_owned(), json!("AAAA"));
            assert!(has_private_members(&jwk), "{member}");
        }
        assert!(!has_private_members(&object(
            json!({"kty": "EC", "x": "", "y": ""})
        )));
    }
}
