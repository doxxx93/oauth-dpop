//! The example DPoP proofs of RFC 9449 as fixed vectors.
//!
//! The examples were signed with a private key the RFC does not publish, and
//! ECDSA signatures differ per key, so the crate cannot reproduce them byte
//! for byte. Instead every example is verified against the JWK in its header
//! and the crate's own proofs, made with the clock pinned to the example's
//! `iat`, must have the same header and claims apart from the key and `jti`.

mod support;

use std::time::{Duration, UNIX_EPOCH};

use oauth_dpop::DpopKey;
use serde_json::{Value, json};
use support::verify_es256;

/// RFC 9449 figure 2: the DPoP header of a token request.
const FIGURE_2: &str = concat!(
    "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6Ik",
    "VDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCR",
    "nMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JE",
    "QSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiItQndDM0VTYzZhY2MybFRjIiwiaHRtIj",
    "oiUE9TVCIsImh0dSI6Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tL3Rva2VuIiwia",
    "WF0IjoxNTYyMjYyNjE2fQ.2-GxA6T8lP4vfrg8v-FdWP0A0zdrj8igiMLvqRMUvwnQg",
    "4PtFLbdLXiOSsX0x7NVY-FNyJK70nfbV37xRZT3Lg",
);

/// RFC 9449 figure 5: the token request with an authorization code.
const FIGURE_5: &str = concat!(
    "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6Ik",
    "VDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCR",
    "nMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JE",
    "QSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiItQndDM0VTYzZhY2MybFRjIiwiaHRtIj",
    "oiUE9TVCIsImh0dSI6Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tL3Rva2VuIiwia",
    "WF0IjoxNTYyMjYyNjE2fQ.2-GxA6T8lP4vfrg8v-FdWP0A0zdrj8igiMLvqRMUvwnQg",
    "4PtFLbdLXiOSsX0x7NVY-FNyJK70nfbV37xRZT3Lg",
);

/// RFC 9449 figure 7: the token request with a refresh token.
const FIGURE_7: &str = concat!(
    "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6Ik",
    "VDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCR",
    "nMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JE",
    "QSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiItQndDM0VTYzZhY2MybFRjIiwiaHRtIj",
    "oiUE9TVCIsImh0dSI6Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tL3Rva2VuIiwia",
    "WF0IjoxNTYyMjY1Mjk2fQ.pAqut2IRDm_De6PR93SYmGBPXpwrAk90e8cP2hjiaG5Qs",
    "GSuKDYW7_X620BxqhvYC8ynrrvZLTk41mSRroapUA",
);

/// RFC 9449 figure 13: the DPoP header of a protected resource request.
const FIGURE_13: &str = concat!(
    "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6Ik",
    "VDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCR",
    "nMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JE",
    "QSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiJlMWozVl9iS2ljOC1MQUVCIiwiaHRtIj",
    "oiR0VUIiwiaHR1IjoiaHR0cHM6Ly9yZXNvdXJjZS5leGFtcGxlLm9yZy9wcm90ZWN0Z",
    "WRyZXNvdXJjZSIsImlhdCI6MTU2MjI2MjYxOCwiYXRoIjoiZlVIeU8ycjJaM0RaNTNF",
    "c05yV0JiMHhXWG9hTnk1OUlpS0NBcWtzbVFFbyJ9.2oW9RP35yRqzhrtNP86L-Ey71E",
    "OptxRimPPToA1plemAgR6pxHF8y6-yqyVnmcw6Fy1dqd-jfxSYoMxhAJpLjA",
);

/// RFC 9449 figures 6 and 13: the access token.
const ACCESS_TOKEN: &str = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU";

fn rfc_header() -> Value {
    // RFC 9449 figure 4.
    json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": {
            "kty": "EC",
            "x": "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
            "y": "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA",
            "crv": "P-256",
        },
    })
}

fn key_at(iat: u64) -> DpopKey {
    DpopKey::generate()
        .unwrap()
        .with_clock(move || UNIX_EPOCH + Duration::from_secs(iat))
}

/// Checks that `ours` has the same header as the RFC example apart from the
/// key, and the same claims apart from `jti`.
fn assert_same_shape(ours: &str, rfc: &str) {
    let ours = verify_es256(ours).unwrap();
    let rfc = verify_es256(rfc).unwrap();

    let mut our_header = ours.header.clone();
    let mut rfc_header = rfc.header.clone();
    let our_jwk = our_header.as_object_mut().unwrap().remove("jwk").unwrap();
    let rfc_jwk = rfc_header.as_object_mut().unwrap().remove("jwk").unwrap();
    assert_eq!(our_header, rfc_header);
    let members = |jwk: &Value| {
        let mut keys: Vec<String> = jwk.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    assert_eq!(members(&our_jwk), members(&rfc_jwk));
    assert_eq!(our_jwk["kty"], rfc_jwk["kty"]);
    assert_eq!(our_jwk["crv"], rfc_jwk["crv"]);

    let mut our_claims = ours.claims.clone();
    let mut rfc_claims = rfc.claims.clone();
    let our_jti = our_claims.as_object_mut().unwrap().remove("jti").unwrap();
    rfc_claims.as_object_mut().unwrap().remove("jti").unwrap();
    assert_eq!(our_claims, rfc_claims);
    assert!(our_jti.as_str().unwrap().len() >= 16);
}

#[test]
fn figures_2_and_5_are_the_same_proof() {
    assert_eq!(FIGURE_2, FIGURE_5);
}

#[test]
fn figure_2_token_request_proof_verifies() {
    let proof = verify_es256(FIGURE_2).unwrap();
    assert_eq!(proof.header, rfc_header());
    // RFC 9449 figure 4.
    assert_eq!(
        proof.claims,
        json!({
            "jti": "-BwC3ESc6acc2lTc",
            "htm": "POST",
            "htu": "https://server.example.com/token",
            "iat": 1_562_262_616,
        })
    );
}

#[test]
fn figure_7_refresh_proof_verifies() {
    let proof = verify_es256(FIGURE_7).unwrap();
    assert_eq!(proof.header, rfc_header());
    // Figure 7 reuses figure 2's jti for the same htu, so a verifier with a
    // replay store must not see both (RFC 9449 section 11.1).
    assert_eq!(
        proof.claims,
        json!({
            "jti": "-BwC3ESc6acc2lTc",
            "htm": "POST",
            "htu": "https://server.example.com/token",
            "iat": 1_562_265_296,
        })
    );
}

#[test]
fn figure_13_resource_proof_verifies() {
    let proof = verify_es256(FIGURE_13).unwrap();
    assert_eq!(proof.header, rfc_header());
    // RFC 9449 figure 14.
    assert_eq!(
        proof.claims,
        json!({
            "jti": "e1j3V_bKic8-LAEB",
            "htm": "GET",
            "htu": "https://resource.example.org/protectedresource",
            "iat": 1_562_262_618,
            "ath": "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo",
        })
    );
}

#[test]
fn figure_13_ath_matches_its_access_token() {
    // RFC 9449 section 4.2: ath is base64url(SHA-256(ASCII access token)).
    let ours = key_at(1_562_262_618)
        .proof(
            "GET",
            "https://resource.example.org/protectedresource",
            Some(ACCESS_TOKEN),
            None,
        )
        .unwrap();
    assert_eq!(
        support::claims(&ours)["ath"],
        support::claims(FIGURE_13)["ath"]
    );
}

#[test]
fn verifier_rejects_a_proof_with_swapped_claims() {
    // Figure 2's header and signature with figure 7's claims.
    let figure_2: Vec<&str> = FIGURE_2.split('.').collect();
    let figure_7: Vec<&str> = FIGURE_7.split('.').collect();
    let swapped = [figure_2[0], figure_7[1], figure_2[2]].join(".");
    assert!(verify_es256(&swapped).is_err());
}

#[test]
fn token_request_proof_has_the_shape_of_figure_2() {
    let ours = key_at(1_562_262_616)
        .proof("POST", "https://server.example.com/token", None, None)
        .unwrap();
    assert_same_shape(&ours, FIGURE_2);
}

#[test]
fn refresh_proof_has_the_shape_of_figure_7() {
    let ours = key_at(1_562_265_296)
        .proof("POST", "https://server.example.com/token", None, None)
        .unwrap();
    assert_same_shape(&ours, FIGURE_7);
}

#[test]
fn resource_proof_has_the_shape_of_figure_13() {
    let ours = key_at(1_562_262_618)
        .proof(
            "GET",
            "https://resource.example.org/protectedresource",
            Some(ACCESS_TOKEN),
            None,
        )
        .unwrap();
    assert_same_shape(&ours, FIGURE_13);
}

#[test]
fn proof_carries_the_nonce_of_figure_21() {
    // RFC 9449 figure 21: a token request proof with the nonce of figure 20.
    let ours = key_at(1_562_262_616)
        .proof(
            "POST",
            "https://server.example.com/token",
            None,
            Some("eyJ7S_zG.eyJH0-Z.HX4w-7v"),
        )
        .unwrap();
    let mut claims = verify_es256(&ours).unwrap().claims;
    claims.as_object_mut().unwrap().remove("jti");
    assert_eq!(
        claims,
        json!({
            "htm": "POST",
            "htu": "https://server.example.com/token",
            "iat": 1_562_262_616,
            "nonce": "eyJ7S_zG.eyJH0-Z.HX4w-7v",
        })
    );
}
