//! Test-only ES256 DPoP proof verifier. The public `Verifier` is planned for
//! 0.2; this checks only what the client tests need.

#![allow(dead_code)]

use base64ct::{Base64UrlUnpadded, Encoding};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde_json::Value;

/// A DPoP proof whose signature verified.
#[derive(Debug)]
pub struct Proof {
    pub header: Value,
    pub claims: Value,
}

fn decode_json(part: &str) -> Result<Value, String> {
    let bytes = Base64UrlUnpadded::decode_vec(part).map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

/// Verifies an ES256 DPoP proof against the JWK in its own header
/// (RFC 9449 section 4.3, checks 2, 4, 5, 6 and 7).
pub fn verify_es256(proof: &str) -> Result<Proof, String> {
    // Check 2: a single well-formed JWT.
    let parts: Vec<&str> = proof.split('.').collect();
    let [header_b64, claims_b64, signature_b64] = parts[..] else {
        return Err("not a compact JWS".into());
    };
    let header = decode_json(header_b64)?;
    let claims = decode_json(claims_b64)?;

    // Check 4: typ is dpop+jwt. Check 5: alg (only ES256 here).
    if header["typ"] != "dpop+jwt" {
        return Err(format!("typ {}", header["typ"]));
    }
    if header["alg"] != "ES256" {
        return Err(format!("alg {}", header["alg"]));
    }

    // Check 7: no private key in jwk.
    let jwk = header["jwk"].as_object().ok_or("no jwk")?;
    for private in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
        if jwk.contains_key(private) {
            return Err(format!("jwk has private member {private}"));
        }
    }
    if jwk.get("kty").and_then(Value::as_str) != Some("EC")
        || jwk.get("crv").and_then(Value::as_str) != Some("P-256")
    {
        return Err("jwk is not a P-256 EC key".into());
    }

    // Check 6: the signature verifies with the jwk.
    let coordinate = |name: &str| -> Result<Vec<u8>, String> {
        let value = jwk
            .get(name)
            .and_then(Value::as_str)
            .ok_or("no coordinate")?;
        Base64UrlUnpadded::decode_vec(value).map_err(|e| e.to_string())
    };
    let mut sec1 = vec![0x04];
    sec1.extend(coordinate("x")?);
    sec1.extend(coordinate("y")?);
    let key = VerifyingKey::from_sec1_bytes(&sec1).map_err(|e| e.to_string())?;
    let signature = Base64UrlUnpadded::decode_vec(signature_b64).map_err(|e| e.to_string())?;
    let signature = Signature::from_slice(&signature).map_err(|e| e.to_string())?;
    let signing_input = &proof[..header_b64.len() + 1 + claims_b64.len()];
    key.verify(signing_input.as_bytes(), &signature)
        .map_err(|e| e.to_string())?;

    Ok(Proof { header, claims })
}

/// The claims of a proof, without checking the signature.
pub fn claims(proof: &str) -> Value {
    decode_json(proof.split('.').nth(1).expect("compact JWS")).expect("JSON claims")
}
