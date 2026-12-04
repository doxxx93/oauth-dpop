//! The server side: `Verifier` against the RFC 9449 examples, proofs signed
//! by OpenSSL for every algorithm, proofs from `DpopKey`, and one negative
//! test for each check of RFC 9449 section 4.3.

#![cfg(feature = "verifier")]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64UrlUnpadded, Encoding};
use oauth_dpop::DpopKey;
use oauth_dpop::verifier::{
    Algorithm, BoxError, DynReplayStore, HmacNonces, MemoryReplayStore, NonceOutcome, NoncePolicy,
    NonceRequest, ProofError, ReplayEntry, ReplayStore, Request, Verifier, VerifyError,
};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn at(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn pinned(secs: u64) -> Verifier {
    Verifier::new().with_clock(move || at(secs))
}

/// The proof error of a refused request.
fn proof_error(result: Result<oauth_dpop::verifier::VerifiedProof, VerifyError>) -> ProofError {
    match result {
        Err(VerifyError::InvalidProof(error)) => {
            assert_eq!(
                VerifyError::InvalidProof(error.clone()).error_code(),
                Some("invalid_dpop_proof")
            );
            error
        }
        other => panic!("expected an invalid proof, got {other:?}"),
    }
}

// RFC 9449 example proofs, signed with the key of figure 4.

/// Figure 2: a token request (`POST https://server.example.com/token`).
const FIGURE_2: &str = concat!(
    "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6Ik",
    "VDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCR",
    "nMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JE",
    "QSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiItQndDM0VTYzZhY2MybFRjIiwiaHRtIj",
    "oiUE9TVCIsImh0dSI6Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tL3Rva2VuIiwia",
    "WF0IjoxNTYyMjYyNjE2fQ.2-GxA6T8lP4vfrg8v-FdWP0A0zdrj8igiMLvqRMUvwnQg",
    "4PtFLbdLXiOSsX0x7NVY-FNyJK70nfbV37xRZT3Lg",
);
const FIGURE_2_IAT: u64 = 1_562_262_616;

/// Figure 7: a refresh request, with figure 2's `jti` and `htu`.
const FIGURE_7: &str = concat!(
    "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6Ik",
    "VDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCR",
    "nMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JE",
    "QSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiItQndDM0VTYzZhY2MybFRjIiwiaHRtIj",
    "oiUE9TVCIsImh0dSI6Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tL3Rva2VuIiwia",
    "WF0IjoxNTYyMjY1Mjk2fQ.pAqut2IRDm_De6PR93SYmGBPXpwrAk90e8cP2hjiaG5Qs",
    "GSuKDYW7_X620BxqhvYC8ynrrvZLTk41mSRroapUA",
);
const FIGURE_7_IAT: u64 = 1_562_265_296;

/// Figure 13: a protected resource request with `ath`.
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
const FIGURE_13_IAT: u64 = 1_562_262_618;

/// Figures 6 and 13: the access token.
const ACCESS_TOKEN: &str = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU";
/// Section 6.1 and figure 8: the thumbprint of the example key.
const RFC_JKT: &str = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";

#[tokio::test]
async fn rfc_token_request_figure_2() {
    let request = Request::new("POST", "https://server.example.com/token", [FIGURE_2]);
    let verified = pinned(FIGURE_2_IAT).verify(&request).await.unwrap();
    assert_eq!(verified.jkt(), RFC_JKT);
    assert_eq!(verified.algorithm(), Algorithm::Es256);
    assert_eq!(verified.jti(), "-BwC3ESc6acc2lTc");
    assert_eq!(verified.issued_at(), at(FIGURE_2_IAT));
    assert_eq!(verified.next_nonce(), None);
}

#[tokio::test]
async fn rfc_resource_request_figure_13() {
    // Section 7.1: the token is bound to the key of the proof (figure 9's
    // cnf.jkt is RFC_JKT).
    let request = Request::new(
        "GET",
        "https://resource.example.org/protectedresource",
        [FIGURE_13],
    )
    .with_access_token(ACCESS_TOKEN, RFC_JKT);
    let verified = pinned(FIGURE_13_IAT).verify(&request).await.unwrap();
    assert_eq!(verified.jkt(), RFC_JKT);
}

#[tokio::test]
async fn rfc_figures_2_and_7_share_a_jti_so_the_second_is_a_replay() {
    // Section 11.1. Figure 7 reuses figure 2's jti for the same htu; with a
    // window long enough to hold both, the second is refused.
    let now = Arc::new(AtomicU64::new(FIGURE_2_IAT));
    let clock = now.clone();
    let verifier = Verifier::new()
        .with_max_age(Duration::from_secs(3_600))
        .with_clock(move || at(clock.load(Ordering::Relaxed)));
    let uri = "https://server.example.com/token";
    verifier
        .verify(&Request::new("POST", uri, [FIGURE_2]))
        .await
        .unwrap();
    now.store(FIGURE_7_IAT, Ordering::Relaxed);
    let replay = verifier
        .verify(&Request::new("POST", uri, [FIGURE_7]))
        .await;
    assert_eq!(proof_error(replay), ProofError::Replayed);
    // With a fresh store figure 7 is fine on its own.
    let fresh = Verifier::new().with_clock(|| at(FIGURE_7_IAT));
    fresh
        .verify(&Request::new("POST", uri, [FIGURE_7]))
        .await
        .unwrap();
}

/// Proofs signed with keys made by OpenSSL 4.1.1 (`openssl genpkey`) and
/// signatures from `openssl dgst` (ECDSA, RSASSA-PKCS1-v1_5, RSASSA-PSS with
/// `rsa_pss_saltlen:digest`) and `openssl pkeyutl -rawin` (Ed25519). Every
/// proof is `GET https://rs.example.com/api` at `iat` 1765000000 with
/// figure 13's access token in `ath` and a nonce. The `jkt`s were computed
/// separately (Python's hashlib over the RFC 7638 input).
const OPENSSL_VECTORS: &[(&str, &str, &str)] = &[
    (
        "ES256",
        "7zjZPCGhxcGAOWTlNMGmTAXeFvvEPLzReb9M7mdWZ-M",
        concat!(
            "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwiY3J2Ijoi",
            "UC0yNTYiLCJ4IjoiNDdsN1NfNFJQSnl3WUI0OTlwWmhLUGN2NHpGeElCWDdsZm5JM1NfX3NucyIs",
            "InkiOiJ4TGFITW1HbExwZ0tGRzdUSVBPTkp0UF9RemN2dDNnbFE4Q01qR3ZBZ0RJIn19.eyJqdGk",
            "iOiJETzVHZTZxZ0Z1Z2dtclN6alhkemhnIiwiaHRtIjoiR0VUIiwiaHR1IjoiaHR0cHM6Ly9ycy5",
            "leGFtcGxlLmNvbS9hcGkiLCJpYXQiOjE3NjUwMDAwMDAsImF0aCI6ImZVSHlPMnIyWjNEWjUzRXN",
            "OcldCYjB4V1hvYU55NTlJaUtDQXFrc21RRW8iLCJub25jZSI6ImV5SjdTX3pHLmV5SkgwLVouSFg",
            "0dy03diJ9.8eWDvz1Zb5LSeYIb03u0wcdqZqlzA8NNfS_JiRF8UXxBgXPSBUwt-WdSBUcmz9vWq0",
            "SHL92FWFhu-nY8VkNBnQ",
        ),
    ),
    (
        "ES384",
        "sWTmp38dLNcqTmmE5FzHAzkum4sL5B1etMkPwfiMAYg",
        concat!(
            "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMzg0IiwiandrIjp7Imt0eSI6IkVDIiwiY3J2Ijoi",
            "UC0zODQiLCJ4IjoiUmstaW5QYXg3aXdiSWhCdTVMUkFrQ3VPY3lEekd6WFJKckhCZHVmbnE3VmQ5",
            "TmdiNmx4OWNhWUpzdGtBSWNsZSIsInkiOiJ2SnJxWDg3RTFhWFZoRDdYcHZkanEwRDlnenYwWHZm",
            "REZ1QklnX0l6NkNqUWlWU09Pel9PX2lhZEpjVHg0cklQIn19.eyJqdGkiOiJ0TGlCaExTUW5ZdzV",
            "3LUJsRk0xUEF3IiwiaHRtIjoiR0VUIiwiaHR1IjoiaHR0cHM6Ly9ycy5leGFtcGxlLmNvbS9hcGk",
            "iLCJpYXQiOjE3NjUwMDAwMDAsImF0aCI6ImZVSHlPMnIyWjNEWjUzRXNOcldCYjB4V1hvYU55NTl",
            "JaUtDQXFrc21RRW8iLCJub25jZSI6ImV5SjdTX3pHLmV5SkgwLVouSFg0dy03diJ9.kD-qdAo9y5",
            "rq1oa41_44PrmmGgErItM18Ex7-ahQAr5J9XCu8X5X-AYAG1Lx_wwiOZjBrGD7VAd1BF6wWDUIFg",
            "wyhCzucLvGLACjl1Me4HhJ5JOmmM0dSl-YHs-UbEMB",
        ),
    ),
    (
        "ES512",
        "ZNrMDv8dvUjo8qi7PEUNuKseDVdaXjCW7rcf-8Pypkw",
        concat!(
            "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTNTEyIiwiandrIjp7Imt0eSI6IkVDIiwiY3J2Ijoi",
            "UC01MjEiLCJ4IjoiQUtoTHZnc1Z5bnFqUV9ENnRzdGx3NUpuYmtfRGlhYXZOMnR2ZWdiWUZFQlQ4",
            "dlFMLTk2R0RVRkgydXpkYUcySUdCN3Q1V01uSkRqaHlxcjBvZTNmUnJHYiIsInkiOiJBTXhFZ0Vx",
            "U3VUai10aHR1bndGaEN4X0dBZUlidnM0bENVWTI5NU5IdURLZlRQS1pzX0MxNXhNeUdfRk93eDc3",
            "Y216b2haN1pmRTBkZllEQ2pCSGcwMjQyIn19.eyJqdGkiOiJqbkhDajNrNjdZQTgtVEV2SENaUlR",
            "nIiwiaHRtIjoiR0VUIiwiaHR1IjoiaHR0cHM6Ly9ycy5leGFtcGxlLmNvbS9hcGkiLCJpYXQiOjE",
            "3NjUwMDAwMDAsImF0aCI6ImZVSHlPMnIyWjNEWjUzRXNOcldCYjB4V1hvYU55NTlJaUtDQXFrc21",
            "RRW8iLCJub25jZSI6ImV5SjdTX3pHLmV5SkgwLVouSFg0dy03diJ9.AY3sUc9mOr8sZOyCm0TWyY",
            "dqRR3JqNhcxw5hokjy6UM4XbFAflHM36r00zxYIyYpWcDUBRQvOEtebCQTPhtiF-cjAOZOtxuX0o",
            "Lp-KLHWtMA1P8FnQIpA6gUUl9S4d6dIMkUFjboTrsQcAykhfzbrT4J3MuJvdYr_Jz3yndN60nF5x",
            "cu",
        ),
    ),
    (
        "PS256",
        "mnhB2PCyKSoO39gGHHkkYhlFJuMD5vLXnaXBPaQOkgc",
        concat!(
            "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IlBTMjU2IiwiandrIjp7Imt0eSI6IlJTQSIsIm4iOiJv",
            "dmhEMEVwTFd1RDlxM3pjck1kM1l6aWNjQnp2UTJyZDdiQlg2WVY3V3ZmR0FkTjFlMDhwMWJxOTU0",
            "aGx4Y3U3cFVtU1lDTmk4NTJQWkFTVTlLcWU1MVFYVDhXTkZIcU0xcnUteVRNQXVZeVNHbWowZTFz",
            "OVFMbHVOS3dEZ29rRHBuNVRXbDJPX09RQlE1UTRUNmg3WTFGdUJFN0pwNTRYUVpiZ2tPMkFreS1U",
            "QW55ZDktQ0NIRHItVUl4cHpmYkc3Ti1hZ19OSXNGZ3VFTGNPLUFyTFQ5ZjhEdUZNSzZOVER4TTl2",
            "UzJxYkhBek5ILUZJQmZjRUtaNXhBWEkzM1JIWTFnQW50V0lHVnM4QUtfZkJDdmFIeVZSTEhIMzZU",
            "QzNiUEFXSWxROWlEbUFUTG5YSWRvSU1ja0ExWXFCZ29vanJGb1VjTkdOZms1Vk9uem9LUFRkYXci",
            "LCJlIjoiQVFBQiJ9fQ.eyJqdGkiOiJxN2hmckoxRDROWkZHQlJFOE9Bd1VnIiwiaHRtIjoiR0VUI",
            "iwiaHR1IjoiaHR0cHM6Ly9ycy5leGFtcGxlLmNvbS9hcGkiLCJpYXQiOjE3NjUwMDAwMDAsImF0a",
            "CI6ImZVSHlPMnIyWjNEWjUzRXNOcldCYjB4V1hvYU55NTlJaUtDQXFrc21RRW8iLCJub25jZSI6I",
            "mV5SjdTX3pHLmV5SkgwLVouSFg0dy03diJ9.HaLQHEYwZe9nt1SBmfacFc0ah-zezzxsO_Y_2e2S",
            "wah2FcZOFSv5TyUqAI62vCuO_QWBYPAMFYDt4fqxjRQnpt1-LNc99iQ0E8cKhatZsjygWlLuWl7b",
            "FXPgs9ZV0s6sKjmaTcI0cCYElD2OMbI53yClwkjgA6NxdxhPizxzFvJbndbvLNwOEgfy9RsJO3w5",
            "VxWIyNBN4QVWlLBlpbZYL87O6kGIqX-zcM7vOtpF4TAzG_EpTO_mZlVJKc8d6J7yylRP1ztxPOTl",
            "Xa3X8KHDs6BkkbKvI-CTC1h8dZGRSN4mNcCgqnB5RtwdVrLCemo39MUhE0qgVd_1AXQcy_j39Q",
        ),
    ),
    (
        "PS384",
        "mnhB2PCyKSoO39gGHHkkYhlFJuMD5vLXnaXBPaQOkgc",
        concat!(
            "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IlBTMzg0IiwiandrIjp7Imt0eSI6IlJTQSIsIm4iOiJv",
            "dmhEMEVwTFd1RDlxM3pjck1kM1l6aWNjQnp2UTJyZDdiQlg2WVY3V3ZmR0FkTjFlMDhwMWJxOTU0",
            "aGx4Y3U3cFVtU1lDTmk4NTJQWkFTVTlLcWU1MVFYVDhXTkZIcU0xcnUteVRNQXVZeVNHbWowZTFz",
            "OVFMbHVOS3dEZ29rRHBuNVRXbDJPX09RQlE1UTRUNmg3WTFGdUJFN0pwNTRYUVpiZ2tPMkFreS1U",
            "QW55ZDktQ0NIRHItVUl4cHpmYkc3Ti1hZ19OSXNGZ3VFTGNPLUFyTFQ5ZjhEdUZNSzZOVER4TTl2",
            "UzJxYkhBek5ILUZJQmZjRUtaNXhBWEkzM1JIWTFnQW50V0lHVnM4QUtfZkJDdmFIeVZSTEhIMzZU",
            "QzNiUEFXSWxROWlEbUFUTG5YSWRvSU1ja0ExWXFCZ29vanJGb1VjTkdOZms1Vk9uem9LUFRkYXci",
            "LCJlIjoiQVFBQiJ9fQ.eyJqdGkiOiJXblFENERpMXUxWmZaT2tUSE1ZZk9BIiwiaHRtIjoiR0VUI",
            "iwiaHR1IjoiaHR0cHM6Ly9ycy5leGFtcGxlLmNvbS9hcGkiLCJpYXQiOjE3NjUwMDAwMDAsImF0a",
            "CI6ImZVSHlPMnIyWjNEWjUzRXNOcldCYjB4V1hvYU55NTlJaUtDQXFrc21RRW8iLCJub25jZSI6I",
            "mV5SjdTX3pHLmV5SkgwLVouSFg0dy03diJ9.TUGJ4ltM4UIq8F5aa42hBrDIn9IV8EQn5t6NFuc1",
            "xH2htiNjk8nsmSEqvY0T-cwy3QreNdFq2WPFC4Os7NSgdgMCTUc27rudyUQDWqO6LkxGcTowmjrT",
            "4X-Tr5XyowE6Bje08Ko0fS3PpkWsmZh0Ji-Oe6BxLwIlIN2WL7xsU4nClnKTzUYNthsUz71CWLxF",
            "hJ6Yk81UJtRHuQmD_Oqnvyldo3uF_G9KxHHGwkMmfI4UIFtxL0YiahbmEUJDXNsiWwo6px-rICEx",
            "E-WwwH1-4tpvM7Dop7uaGeq5T5d4Pa2JffosTxK_r0tdgtnmj3fTPaJDc7I-MT5_ogf5wRPg6w",
        ),
    ),
    (
        "PS512",
        "mnhB2PCyKSoO39gGHHkkYhlFJuMD5vLXnaXBPaQOkgc",
        concat!(
            "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IlBTNTEyIiwiandrIjp7Imt0eSI6IlJTQSIsIm4iOiJv",
            "dmhEMEVwTFd1RDlxM3pjck1kM1l6aWNjQnp2UTJyZDdiQlg2WVY3V3ZmR0FkTjFlMDhwMWJxOTU0",
            "aGx4Y3U3cFVtU1lDTmk4NTJQWkFTVTlLcWU1MVFYVDhXTkZIcU0xcnUteVRNQXVZeVNHbWowZTFz",
            "OVFMbHVOS3dEZ29rRHBuNVRXbDJPX09RQlE1UTRUNmg3WTFGdUJFN0pwNTRYUVpiZ2tPMkFreS1U",
            "QW55ZDktQ0NIRHItVUl4cHpmYkc3Ti1hZ19OSXNGZ3VFTGNPLUFyTFQ5ZjhEdUZNSzZOVER4TTl2",
            "UzJxYkhBek5ILUZJQmZjRUtaNXhBWEkzM1JIWTFnQW50V0lHVnM4QUtfZkJDdmFIeVZSTEhIMzZU",
            "QzNiUEFXSWxROWlEbUFUTG5YSWRvSU1ja0ExWXFCZ29vanJGb1VjTkdOZms1Vk9uem9LUFRkYXci",
            "LCJlIjoiQVFBQiJ9fQ.eyJqdGkiOiJzSTd4NHFnQ1pLaUZ6dUpJS3BjYURnIiwiaHRtIjoiR0VUI",
            "iwiaHR1IjoiaHR0cHM6Ly9ycy5leGFtcGxlLmNvbS9hcGkiLCJpYXQiOjE3NjUwMDAwMDAsImF0a",
            "CI6ImZVSHlPMnIyWjNEWjUzRXNOcldCYjB4V1hvYU55NTlJaUtDQXFrc21RRW8iLCJub25jZSI6I",
            "mV5SjdTX3pHLmV5SkgwLVouSFg0dy03diJ9.i47osi5RpKD8cG_E4cRoMOlAB-xWhhxhOQqRAn0I",
            "_FlglVP8n2BpZJ6MKgwhw-IE7dhc-FTUzDvD4pBe6ZlYcTz9bV0_dq2PvJbA4HPJc11_yNaW3AiL",
            "bbFK5W0w_5gfNvNQrvsCkbRayDaRvFuu2af14bneC_QAwEMvhon3UhPLiSK2JWjrZkCo0-IgItrz",
            "p8CDU2dbOtZc72AoC-9W8T00V-Dxt6SniFM_n3Y3NsIai_2_fOoLayh8Ud6LPOpSofy7dj0S3K5f",
            "2JP1zoNo8F3CrT_BEkfjLkdSRVYsyGuvlJgqZ9W85u1Qz3dgAEbXhBc9RvUOVUk3KreEcyKxNg",
        ),
    ),
    (
        "RS256",
        "mnhB2PCyKSoO39gGHHkkYhlFJuMD5vLXnaXBPaQOkgc",
        concat!(
            "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IlJTMjU2IiwiandrIjp7Imt0eSI6IlJTQSIsIm4iOiJv",
            "dmhEMEVwTFd1RDlxM3pjck1kM1l6aWNjQnp2UTJyZDdiQlg2WVY3V3ZmR0FkTjFlMDhwMWJxOTU0",
            "aGx4Y3U3cFVtU1lDTmk4NTJQWkFTVTlLcWU1MVFYVDhXTkZIcU0xcnUteVRNQXVZeVNHbWowZTFz",
            "OVFMbHVOS3dEZ29rRHBuNVRXbDJPX09RQlE1UTRUNmg3WTFGdUJFN0pwNTRYUVpiZ2tPMkFreS1U",
            "QW55ZDktQ0NIRHItVUl4cHpmYkc3Ti1hZ19OSXNGZ3VFTGNPLUFyTFQ5ZjhEdUZNSzZOVER4TTl2",
            "UzJxYkhBek5ILUZJQmZjRUtaNXhBWEkzM1JIWTFnQW50V0lHVnM4QUtfZkJDdmFIeVZSTEhIMzZU",
            "QzNiUEFXSWxROWlEbUFUTG5YSWRvSU1ja0ExWXFCZ29vanJGb1VjTkdOZms1Vk9uem9LUFRkYXci",
            "LCJlIjoiQVFBQiJ9fQ.eyJqdGkiOiJZMnctSVVJV0lwUTUxWTVzVklQQTZRIiwiaHRtIjoiR0VUI",
            "iwiaHR1IjoiaHR0cHM6Ly9ycy5leGFtcGxlLmNvbS9hcGkiLCJpYXQiOjE3NjUwMDAwMDAsImF0a",
            "CI6ImZVSHlPMnIyWjNEWjUzRXNOcldCYjB4V1hvYU55NTlJaUtDQXFrc21RRW8iLCJub25jZSI6I",
            "mV5SjdTX3pHLmV5SkgwLVouSFg0dy03diJ9.ktqA83quvcYmymQyUbfc8xgiWmfxF6gA4SzLkj91",
            "CeHR0JfAtoEVLp78ekL91dcjatgmjZQVmWi11BCaCF0KaMoLGD8bxe2V0VJeKWJCLoiC9dIGJ_Vd",
            "LgWENoFZ5ONIfjMFAWwF7MNM4Qum8EH3THUOBj4Ee6lbpWwqTFPqECIrTG9-fHlnnrPQr79hw9W7",
            "11mmYWaDMyAL5wyZDnNrtwEyE1NDwVA46B_CsgC2DFIR8GcEVwfRaXBXewuAy3qubY2U8B9V5I-M",
            "-HPTVveuof6W5gxgNtmOf80aW336Wu_tmmrvizQbP-UZ3J7hJE5ctDiMhP2qXCrO47IwXEXA6A",
        ),
    ),
    (
        "RS384",
        "mnhB2PCyKSoO39gGHHkkYhlFJuMD5vLXnaXBPaQOkgc",
        concat!(
            "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IlJTMzg0IiwiandrIjp7Imt0eSI6IlJTQSIsIm4iOiJv",
            "dmhEMEVwTFd1RDlxM3pjck1kM1l6aWNjQnp2UTJyZDdiQlg2WVY3V3ZmR0FkTjFlMDhwMWJxOTU0",
            "aGx4Y3U3cFVtU1lDTmk4NTJQWkFTVTlLcWU1MVFYVDhXTkZIcU0xcnUteVRNQXVZeVNHbWowZTFz",
            "OVFMbHVOS3dEZ29rRHBuNVRXbDJPX09RQlE1UTRUNmg3WTFGdUJFN0pwNTRYUVpiZ2tPMkFreS1U",
            "QW55ZDktQ0NIRHItVUl4cHpmYkc3Ti1hZ19OSXNGZ3VFTGNPLUFyTFQ5ZjhEdUZNSzZOVER4TTl2",
            "UzJxYkhBek5ILUZJQmZjRUtaNXhBWEkzM1JIWTFnQW50V0lHVnM4QUtfZkJDdmFIeVZSTEhIMzZU",
            "QzNiUEFXSWxROWlEbUFUTG5YSWRvSU1ja0ExWXFCZ29vanJGb1VjTkdOZms1Vk9uem9LUFRkYXci",
            "LCJlIjoiQVFBQiJ9fQ.eyJqdGkiOiIzMFdlUGZWZVRWbVR3WVVGM1RxR3V3IiwiaHRtIjoiR0VUI",
            "iwiaHR1IjoiaHR0cHM6Ly9ycy5leGFtcGxlLmNvbS9hcGkiLCJpYXQiOjE3NjUwMDAwMDAsImF0a",
            "CI6ImZVSHlPMnIyWjNEWjUzRXNOcldCYjB4V1hvYU55NTlJaUtDQXFrc21RRW8iLCJub25jZSI6I",
            "mV5SjdTX3pHLmV5SkgwLVouSFg0dy03diJ9.WVoosuatfUGp0Jlt6KXpKLaF18jJ1JS21itrELt4",
            "VOWTRNiLurv8hOl0-1YaXlARGXf_6gEQ4-1bLq4vzZuCmzSI__NJ-_Pl4yVEOAyM-Qfs2mEmW2nq",
            "nltxFhnRti9ykwOEW3H8gytom3JndTF2mKQVdEtxTElAsHad7F38Iw7TgNH7trpcwl9QDlOhCgTd",
            "vhifZPfPvXDXFIoAXlTK5LW-C-QbIeWLxmrS-VyE44ZbTK5pOnXuTrO0MRMG_zjnG8EJsoF3H7GJ",
            "Lr9yaoZASyfD1d9l1mriJhLz1Fixvx2cYnTsMZgmpF_tMGsigIT6GqvcOXEYv1hAtOl-lZ4uAQ",
        ),
    ),
    (
        "RS512",
        "mnhB2PCyKSoO39gGHHkkYhlFJuMD5vLXnaXBPaQOkgc",
        concat!(
            "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IlJTNTEyIiwiandrIjp7Imt0eSI6IlJTQSIsIm4iOiJv",
            "dmhEMEVwTFd1RDlxM3pjck1kM1l6aWNjQnp2UTJyZDdiQlg2WVY3V3ZmR0FkTjFlMDhwMWJxOTU0",
            "aGx4Y3U3cFVtU1lDTmk4NTJQWkFTVTlLcWU1MVFYVDhXTkZIcU0xcnUteVRNQXVZeVNHbWowZTFz",
            "OVFMbHVOS3dEZ29rRHBuNVRXbDJPX09RQlE1UTRUNmg3WTFGdUJFN0pwNTRYUVpiZ2tPMkFreS1U",
            "QW55ZDktQ0NIRHItVUl4cHpmYkc3Ti1hZ19OSXNGZ3VFTGNPLUFyTFQ5ZjhEdUZNSzZOVER4TTl2",
            "UzJxYkhBek5ILUZJQmZjRUtaNXhBWEkzM1JIWTFnQW50V0lHVnM4QUtfZkJDdmFIeVZSTEhIMzZU",
            "QzNiUEFXSWxROWlEbUFUTG5YSWRvSU1ja0ExWXFCZ29vanJGb1VjTkdOZms1Vk9uem9LUFRkYXci",
            "LCJlIjoiQVFBQiJ9fQ.eyJqdGkiOiJkblpKQU9hZ0VhQjhPREZIVTZHRVRBIiwiaHRtIjoiR0VUI",
            "iwiaHR1IjoiaHR0cHM6Ly9ycy5leGFtcGxlLmNvbS9hcGkiLCJpYXQiOjE3NjUwMDAwMDAsImF0a",
            "CI6ImZVSHlPMnIyWjNEWjUzRXNOcldCYjB4V1hvYU55NTlJaUtDQXFrc21RRW8iLCJub25jZSI6I",
            "mV5SjdTX3pHLmV5SkgwLVouSFg0dy03diJ9.dkWMo7VfEuUUfpyaSCvFILYW_fIGesC6Fel4aWez",
            "qmNF5QmIy-d6Ns6lSQzbXCAxvT7s3-kPPPlC68gHlRWxC8DHfkTKqT6djkHWbuvfKWviaYPElYI-",
            "gQoT6Sc9hTN-zv5WxYt2-31kxwONoIZ7Qr7Q6AqAMmEaUfNozh7OjGFauOQDB0W7YPlrxGixAIDw",
            "wT_NlYUiuyo7u1PwMoHPQDwLyQG4lvldBp2mVO4DujXGsZj1kUXhreEkanwEDI4m-HaeHQ0DhUJ2",
            "bxWhej2ukRhcZrm9H4DQA6j6RAGYtBHrp-XGRiOkmky-eQExSmetCd500sE1lL7prwaI10XRMw",
        ),
    ),
    (
        "Ed25519",
        "W2uq4WkMZgL_WzVnU4LVY7gV5ST0lH1vow80n5lhBig",
        concat!(
            "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVkMjU1MTkiLCJqd2siOnsia3R5IjoiT0tQIiwiY3J2",
            "IjoiRWQyNTUxOSIsIngiOiJnWlpEODdYRHROQy1pTlZFVThlTGdUNFlYelZfMDNmbTlMM3Fwc0o0",
            "enNnIn19.eyJqdGkiOiI2N21TZ2tMUG9pWFRhX3hOZFVlMGNBIiwiaHRtIjoiR0VUIiwiaHR1Ijo",
            "iaHR0cHM6Ly9ycy5leGFtcGxlLmNvbS9hcGkiLCJpYXQiOjE3NjUwMDAwMDAsImF0aCI6ImZVSHl",
            "PMnIyWjNEWjUzRXNOcldCYjB4V1hvYU55NTlJaUtDQXFrc21RRW8iLCJub25jZSI6ImV5SjdTX3p",
            "HLmV5SkgwLVouSFg0dy03diJ9.eqJdny4VAmKMuZLts8OzcctOvLXi1LN9wuHFrWhEPhghyEMlCU",
            "yp24TWcNYAWaelT9e8pC4guyxZ5aoywjjQDQ",
        ),
    ),
    (
        "EdDSA",
        "W2uq4WkMZgL_WzVnU4LVY7gV5ST0lH1vow80n5lhBig",
        concat!(
            "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVkRFNBIiwiandrIjp7Imt0eSI6Ik9LUCIsImNydiI6",
            "IkVkMjU1MTkiLCJ4IjoiZ1paRDg3WER0TkMtaU5WRVU4ZUxnVDRZWHpWXzAzZm05TDNxcHNKNHpz",
            "ZyJ9fQ.eyJqdGkiOiI0ZnFqR04xUzBCMzBlM2Foeks1OXF3IiwiaHRtIjoiR0VUIiwiaHR1Ijoia",
            "HR0cHM6Ly9ycy5leGFtcGxlLmNvbS9hcGkiLCJpYXQiOjE3NjUwMDAwMDAsImF0aCI6ImZVSHlPM",
            "nIyWjNEWjUzRXNOcldCYjB4V1hvYU55NTlJaUtDQXFrc21RRW8iLCJub25jZSI6ImV5SjdTX3pHL",
            "mV5SkgwLVouSFg0dy03diJ9.TlynbIcz-joXZBN66avTQgmmaX5qs2LqgGwMwxR247gttwsG2L7J",
            "c5hEbo4pnEHiDpuA42RWaaRRWyK9_UmoCA",
        ),
    ),
];
const OPENSSL_IAT: u64 = 1_765_000_000;

#[tokio::test]
async fn every_algorithm_verifies_proofs_signed_by_openssl() {
    assert_eq!(OPENSSL_VECTORS.len(), Algorithm::all().len());
    for (alg, jkt, proof) in OPENSSL_VECTORS {
        let request = Request::new("GET", "https://rs.example.com/api", [*proof])
            .with_access_token(ACCESS_TOKEN, jkt);
        let verified = pinned(OPENSSL_IAT)
            .verify(&request)
            .await
            .unwrap_or_else(|e| panic!("{alg}: {e:?}"));
        assert_eq!(verified.algorithm().name(), *alg);
        assert_eq!(verified.jkt(), *jkt, "{alg}");
    }
}

#[tokio::test]
async fn openssl_proofs_with_a_flipped_signature_bit_fail() {
    // RFC 9449 section 4.3, check 6.
    for (alg, jkt, proof) in OPENSSL_VECTORS {
        let (input, signature) = proof.rsplit_once('.').unwrap();
        let mut signature = Base64UrlUnpadded::decode_vec(signature).unwrap();
        signature[10] ^= 1;
        let tampered = format!("{input}.{}", Base64UrlUnpadded::encode_string(&signature));
        let request = Request::new("GET", "https://rs.example.com/api", [tampered.as_str()])
            .with_access_token(ACCESS_TOKEN, jkt);
        let result = pinned(OPENSSL_IAT).verify(&request).await;
        assert_eq!(proof_error(result), ProofError::InvalidSignature, "{alg}");
    }
}

#[tokio::test]
async fn algorithms_can_be_narrowed() {
    // RFC 9449 section 4.3, check 5: "acceptable per local policy".
    let verifier = pinned(OPENSSL_IAT).with_algorithms([Algorithm::Ed25519, Algorithm::Es256]);
    assert_eq!(
        verifier.algorithms(),
        &[Algorithm::Ed25519, Algorithm::Es256]
    );
    for (alg, jkt, proof) in OPENSSL_VECTORS {
        let request = Request::new("GET", "https://rs.example.com/api", [*proof])
            .with_access_token(ACCESS_TOKEN, jkt);
        let result = verifier.verify(&request).await;
        if *alg == "Ed25519" || *alg == "ES256" {
            result.unwrap();
        } else {
            assert_eq!(
                proof_error(result),
                ProofError::UnsupportedAlgorithm,
                "{alg}"
            );
        }
    }
}

/// A proof made by another implementation.
struct Vector {
    lib: &'static str,
    alg: &'static str,
    /// The thumbprint the library computed (RFC 7638).
    jkt: &'static str,
    method: &'static str,
    uri: &'static str,
    /// Sent with figure 13's access token, bound to `jkt`.
    with_token: bool,
    proof: &'static str,
}

/// Proofs from panva's `dpop` 2.1.2, the most used DPoP client library (npm
/// `dpop`), for every key type it makes (ES256, PS256, RS256, Ed25519), and
/// from panva's `jose` 6.2.19 for the other seven algorithms, both over Node
/// 24.23.0's WebCrypto. The thumbprints are the libraries' own
/// (`calculateThumbprint`, `calculateJwkThumbprint`). `dpop` puts `htu` in
/// the proof as the caller gave it, so one caller passed the full URL with
/// its query and fragment.
const PANVA_VECTORS: &[Vector] = &[
    Vector {
        lib: "dpop",
        alg: "ES256",
        jkt: "Agsf2Zg-IhV_jWueyGTejHNjksIgl8ewyWhId4LFsag",
        method: "GET",
        uri: "https://rs.example.com/api?page=2",
        with_token: true,
        proof: concat!(
            "eyJhbGciOiJFUzI1NiIsInR5cCI6ImRwb3Arand0IiwiandrIjp7Imt0eSI6IkVDIiwiY3J2Ijoi",
            "UC0yNTYiLCJ4IjoiSWdqSkZwaXdLampvbmQ0V2hPREJNOGdjV2ROb0NHVjNGVDZSNWdyMExZVSIs",
            "InkiOiJabGlCWVRXTFBpZkctVnJfSWxCN3ZWTndmSTdQd19vZzFCTWZJbWE2LWNrIn19.eyJpYXQ",
            "iOjE3OTYzNzA5MzYsImp0aSI6IjQwZmE5OWYwLWQwYmQtNGUzZS05ZTZkLTRkNmRhNmM0MjU5ZiI",
            "sImh0bSI6IkdFVCIsIm5vbmNlIjoiZXlKN1NfekcuZXlKSDAtWi5IWDR3LTd2IiwiaHR1IjoiaHR",
            "0cHM6Ly9ycy5leGFtcGxlLmNvbS9hcGkiLCJhdGgiOiJmVUh5TzJyMlozRFo1M0VzTnJXQmIweFd",
            "Yb2FOeTU5SWlLQ0Fxa3NtUUVvIn0.Wd0VM508EvLKfU03YETMrgfrzaa_4GD8qKGP7_k0ZRcX4gj",
            "LuLEjkfzSUB-i9f4PF-93Wa4ug4tSjN9kQDjXig",
        ),
    },
    Vector {
        lib: "dpop",
        alg: "PS256",
        jkt: "Dim8g2H73g_xumeOq7G458LeV4CqLXp8eph7vF3D_Lo",
        method: "GET",
        uri: "https://rs.example.com/api?page=2",
        with_token: true,
        proof: concat!(
            "eyJhbGciOiJQUzI1NiIsInR5cCI6ImRwb3Arand0IiwiandrIjp7Imt0eSI6IlJTQSIsImUiOiJB",
            "UUFCIiwibiI6IjBmTjVsdnpfM0xmNkUxc3hBZUhyOV9YTGlHNk8taTlrV3ZFTGpLN0RKT3Z3MFhJ",
            "QTctNWlGYTk4QzZPbmZIQ3hDSVJYcHdoZXVrM2R2TXhWeFVlVTVybGQycnZiUFJ2OUtzRXhmTUxS",
            "Y2kxTjZrYjRlNkk1RjR3bEwwbmlEdkdGZDN3bFNBUlc2NkJOcmRqQjBnYS1YVjVUNGVlMm0zZ3Nx",
            "VUNCNk0xclFmbWlFZ0dIY1djVl95S0hUaktUbExWYUYyaE1JemNYSWpRVmlnc215dHIyeGk2dlZt",
            "UnVWdmNqV3Z2N3gyTnNHMVhjYnJRT2kzOXhjamhBbGhQX2NaSFpGYlFEVzlMLS1uLV9NN0I5OGll",
            "TUVmUlVDLUp3UzVXRjFLRFNmdm41djRDaU9NclpQZlV4NE5IMEswQVpmTy1qcVBJX1JOSnFWX1NY",
            "NVVFRE81dDI0USJ9fQ.eyJpYXQiOjE3OTYzNzA5MzYsImp0aSI6ImQ4OTdiOGIwLTJjMTctNDBkN",
            "y1iYTkzLTVhYjBhN2I5YTQzMyIsImh0bSI6IkdFVCIsIm5vbmNlIjoiZXlKN1NfekcuZXlKSDAtW",
            "i5IWDR3LTd2IiwiaHR1IjoiaHR0cHM6Ly9ycy5leGFtcGxlLmNvbS9hcGkiLCJhdGgiOiJmVUh5T",
            "zJyMlozRFo1M0VzTnJXQmIweFdYb2FOeTU5SWlLQ0Fxa3NtUUVvIn0.PR6BhqK19ILcWYjGW-yVT",
            "JjMbtupErTbQxnd1WVWfYbmAKtEM65u-2FczI6eYeSmDo2xJY25jclmBybAx4Ai9i5XZB6DW-vOz",
            "hZlt0su1IXaJRtRrk6jA59YsPBJzOZ-n_h4qTLWP-pe5AiaWl83SbozTriNGbFoBUqzQltoevhVh",
            "pzaVar3qT7Z5Zzg6qYs9lXeX9dRrMVfXbDH3CV-ipH3n0h3cgPF6FY-py5liuRkshYL_Tmopam73",
            "foRDv_EyXCcFMBb2ECYUR9k8nvwx_vzYEGwZY803UTFhhHbN0R5VXSs5fHV7z00lOwZc8jvDJtB2",
            "JbbjYCH2zpir-BLBw",
        ),
    },
    Vector {
        lib: "dpop",
        alg: "RS256",
        jkt: "MeS2SSL77_fGaOMJms-dKqVo6HAYGA1XVqOjSld1L34",
        method: "GET",
        uri: "https://rs.example.com/api?page=2",
        with_token: true,
        proof: concat!(
            "eyJhbGciOiJSUzI1NiIsInR5cCI6ImRwb3Arand0IiwiandrIjp7Imt0eSI6IlJTQSIsImUiOiJB",
            "UUFCIiwibiI6InpBWm5xcDFQWGpaT0d6VlRxUTRwb2E4WnRhck50dGs3TnBuUXZSNEhJM1F2dFc4",
            "LXl2bEZYNlBzSXgtb3ZINV8zdlVlWmdoQmptNTBVTUk1TkoyRHFYU3dZcVBGSWhLdndzOGl3MHRE",
            "YTk0dXRHRHZ5OV9oZUdzUE9ZV3BrS0xESURKemVUay1faDhnbVpCOHhJMktKeFJobk9WUEY4Sjg2",
            "ejNYc3ctdWxhb0wxd0RnNGNObVF2dU50Z1lnTzgtN1dSclBFMmRJNlU5LS10V0xieTF0Tl8wVmRu",
            "anBPaWhDZkFEdTZOek9LRlpjdEpXRnJ4eTN3WXlIV1RkdWNRWXlLaHpQZUE2TWthZlZIT1Q1dzVV",
            "UWp1T3R5emhwMjVYVkV6LVdZT2ZkUGZqQjBXdS1ZaHRNVzE5WGZMdUNmLWZPRGo4bFlJU3NoR1Vn",
            "YVc2LVZLeGN5USJ9fQ.eyJpYXQiOjE3OTYzNzA5MzYsImp0aSI6IjA1MGMyOWNlLTdkOWYtNGViZ",
            "S1hZmNhLTQ4ZjA3MzhmNTg3MyIsImh0bSI6IkdFVCIsIm5vbmNlIjoiZXlKN1NfekcuZXlKSDAtW",
            "i5IWDR3LTd2IiwiaHR1IjoiaHR0cHM6Ly9ycy5leGFtcGxlLmNvbS9hcGkiLCJhdGgiOiJmVUh5T",
            "zJyMlozRFo1M0VzTnJXQmIweFdYb2FOeTU5SWlLQ0Fxa3NtUUVvIn0.XNYoYYo8FfbVAxKZxvi9E",
            "R7BmOmGxC4TdjyFOB3aEBHP3fVefv84Aw1DuxgRRpkiNkkpPoiV_8Lyz--oPVYSo8At8yecXKHeb",
            "Cg5Sd9uABWVYk9_xTpiDVlpCreSaCKWHuB6A03TX9gMYXqle8PP3i18h4_VTI7UzCyDClldxgvND",
            "Htyo9FJsM_j7LkfxVY7hb7OY3e9C3wLqp6tLtuHFwy1nJeGaqUjRxbC65MelEeQeWWdOhusfImjT",
            "WFmcoM6RGTfiIksYDrFgWKYOxKW1UmjELYeK_KsL_vDSTsD6fBJ7rexNXGlbw4YngXntwsuyy6zO",
            "n6aZlWKqry3YfL8Bw",
        ),
    },
    Vector {
        lib: "dpop",
        alg: "Ed25519",
        jkt: "h5mLGhdtExS71jTeuLVoRJaNuwQCKyDvdsvPmuzRVBI",
        method: "GET",
        uri: "https://rs.example.com/api?page=2",
        with_token: true,
        proof: concat!(
            "eyJhbGciOiJFZDI1NTE5IiwidHlwIjoiZHBvcCtqd3QiLCJqd2siOnsia3R5IjoiT0tQIiwiY3J2",
            "IjoiRWQyNTUxOSIsIngiOiIyVnVMUU8wTk9relVsd3E4N3RnQ0hPZHFBNDc4djByQVozcmI0RFRY",
            "cXlnIn19.eyJpYXQiOjE3OTYzNzA5MzYsImp0aSI6IjhmMmEzNmEyLTIzMGQtNDY3YS1iOTBiLTI",
            "wYjYzYzEwODM3NCIsImh0bSI6IkdFVCIsIm5vbmNlIjoiZXlKN1NfekcuZXlKSDAtWi5IWDR3LTd",
            "2IiwiaHR1IjoiaHR0cHM6Ly9ycy5leGFtcGxlLmNvbS9hcGkiLCJhdGgiOiJmVUh5TzJyMlozRFo",
            "1M0VzTnJXQmIweFdYb2FOeTU5SWlLQ0Fxa3NtUUVvIn0.adgfBuXHCzd_Y4Nb4aToQJlylEXjYsF",
            "lkfb7csqd8SuSnTiGnJE4WH12ocYO9ICILm0xhZW3ECkT2xAx-xpYCA",
        ),
    },
    Vector {
        lib: "dpop",
        alg: "ES256",
        jkt: "JyY-VEqYhhleEsy6LM34ttB7WanXFzZiR1Y0JE1I_Fg",
        method: "POST",
        uri: "https://as.example.com/token",
        with_token: false,
        proof: concat!(
            "eyJhbGciOiJFUzI1NiIsInR5cCI6ImRwb3Arand0IiwiandrIjp7Imt0eSI6IkVDIiwiY3J2Ijoi",
            "UC0yNTYiLCJ4IjoiTDVNUnc4Y2RrLWVQM3J2WENyU1Bpak5iQkxMVmI3VEpCT1IzeWp2ZVBGSSIs",
            "InkiOiJMWW9YYllNLTJkTXZVc1oycHlILUlZdm13YUhwaDVaOEZWRUpUOHBKamZvIn19.eyJpYXQ",
            "iOjE3OTYzNzA5MzYsImp0aSI6ImI1ZTQ5Y2VjLTNiMjctNDMzYy04MjZhLTc2MzhiMDM0MjllMCI",
            "sImh0bSI6IlBPU1QiLCJodHUiOiJodHRwczovL2FzLmV4YW1wbGUuY29tL3Rva2VuIn0.NMmWvBj",
            "UAuHQIdxqAWvxiQXqMHawcvUjza1w02owjc3O7CVsCgQMac0VzeWMSENyXCOobiQQsXohMwnxA1T",
            "aQA",
        ),
    },
    Vector {
        lib: "dpop",
        alg: "ES256",
        jkt: "JyY-VEqYhhleEsy6LM34ttB7WanXFzZiR1Y0JE1I_Fg",
        method: "GET",
        uri: "https://rs.example.com/api/items?q=a|b&page=2",
        with_token: true,
        proof: concat!(
            "eyJhbGciOiJFUzI1NiIsInR5cCI6ImRwb3Arand0IiwiandrIjp7Imt0eSI6IkVDIiwiY3J2Ijoi",
            "UC0yNTYiLCJ4IjoiTDVNUnc4Y2RrLWVQM3J2WENyU1Bpak5iQkxMVmI3VEpCT1IzeWp2ZVBGSSIs",
            "InkiOiJMWW9YYllNLTJkTXZVc1oycHlILUlZdm13YUhwaDVaOEZWRUpUOHBKamZvIn19.eyJpYXQ",
            "iOjE3OTYzNzA5MzYsImp0aSI6IjEwMjk4ZjE4LTc1ZjctNDg5Yy1iNGQ3LTE3YzEwMzhiMGQxNSI",
            "sImh0bSI6IkdFVCIsImh0dSI6Imh0dHBzOi8vcnMuZXhhbXBsZS5jb20vYXBpL2l0ZW1zP3E9YXx",
            "iJnBhZ2U9MiN0b3AiLCJhdGgiOiJmVUh5TzJyMlozRFo1M0VzTnJXQmIweFdYb2FOeTU5SWlLQ0F",
            "xa3NtUUVvIn0.MI4kry3PcQzKmA7ptKCDww40TJtUPjFTnkH7BzreooeSReSMQJuS4qEySVWfGYE",
            "gk3jMFXiKl-nYLyXyOFRxCQ",
        ),
    },
    Vector {
        lib: "jose",
        alg: "ES384",
        jkt: "ijrG9l6sQOkPdBAEWyPKHsMTqXv3P0Jv3_8-3yuzL8w",
        method: "GET",
        uri: "https://rs.example.com/api?page=2",
        with_token: true,
        proof: concat!(
            "eyJhbGciOiJFUzM4NCIsInR5cCI6ImRwb3Arand0IiwiandrIjp7Imt0eSI6IkVDIiwieCI6Im1o",
            "MnlCMHNXcGc4SThPamNTSGEwZ2dOLXpjSlQ5aXV4aTFwb0lOOUZ1YlAyaXI0c1d4TDExeXhKUmUw",
            "SkozckgiLCJ5IjoieklOX1A4OXRCcDBIbXloWk83QndlTWplcWhXcERDSWFCeVFMM3pDRkpFeHlr",
            "QVVaVl9ZRkd2OUVpeUM0NFYxVCIsImNydiI6IlAtMzg0In19.eyJodG0iOiJHRVQiLCJodHUiOiJ",
            "odHRwczovL3JzLmV4YW1wbGUuY29tL2FwaSIsImF0aCI6ImZVSHlPMnIyWjNEWjUzRXNOcldCYjB",
            "4V1hvYU55NTlJaUtDQXFrc21RRW8iLCJub25jZSI6ImV5SjdTX3pHLmV5SkgwLVouSFg0dy03diI",
            "sImp0aSI6IjAxZGMyZjg2LWExMmQtNDZiMi04YTVlLWM5OWZiYTA3NzRmNiIsImlhdCI6MTc5NjM",
            "3MDkzNn0.zq47dRPfkgWERJ3smg41MZlgLmj0rXthspT63NepUDjytIt7OtOwPqzrif9F2hhxs-b",
            "yAJYIE54FIg58nEVca0HTcP2BRayK5-aQ3tNK3ynONY23v1kKipz3oA9Z1ZCT",
        ),
    },
    Vector {
        lib: "jose",
        alg: "ES512",
        jkt: "YbDwPepzTvFSN5ntEEvei_ruYtsgI6j_Xp7zGt_ON9c",
        method: "GET",
        uri: "https://rs.example.com/api?page=2",
        with_token: true,
        proof: concat!(
            "eyJhbGciOiJFUzUxMiIsInR5cCI6ImRwb3Arand0IiwiandrIjp7Imt0eSI6IkVDIiwieCI6IkFi",
            "NFJlM3NmRmtIWHlGbUZMbmp6LU5jdlNYVjJreFZhY1ZHaUJaam4xR2NvUGhxcjdDOFdMSEV5NllS",
            "RXJ6ZDgyWFhkUkx2aEo0NDNid3dQV1hiSWxUWDAiLCJ5IjoiQU9hbmJ1ZUVUZXpzZlVXZDdGSWdw",
            "S3ZZUWVya1ZBUWpZLVgtQzZNVl95RWxsYXhGY1AtaE5oOTl0RkhSMWV2RUIzNXBkRlhpRlI2eEFN",
            "c2ZaTFF2N1hRSiIsImNydiI6IlAtNTIxIn19.eyJodG0iOiJHRVQiLCJodHUiOiJodHRwczovL3J",
            "zLmV4YW1wbGUuY29tL2FwaSIsImF0aCI6ImZVSHlPMnIyWjNEWjUzRXNOcldCYjB4V1hvYU55NTl",
            "JaUtDQXFrc21RRW8iLCJub25jZSI6ImV5SjdTX3pHLmV5SkgwLVouSFg0dy03diIsImp0aSI6ImU",
            "3ODYyNmI1LWI3N2EtNDcyOC04ZTYyLWUwOWQ0YTY4ZmExNiIsImlhdCI6MTc5NjM3MDkzNn0.AII",
            "xFQJhksb4S-P3WxuhdXCoyAzcPXJcQSRJlRriQaLcyQ6J_Bjsl-1cOkphAn6hgmyBLNLuOtYzYd3",
            "QNQh7qHO4AQdJqOfSrMprgCu2TJxCw0rZlyYBLknITS9uKH-bhwTFmCeX1sI4d-a3NGUSvjcGnwn",
            "5oy2zB4Pd3RlFww8AdXmP",
        ),
    },
    Vector {
        lib: "jose",
        alg: "PS384",
        jkt: "nvYwLQG99be4MO0QoXbGe4K3uENWDJOKCqwhHv8w36s",
        method: "GET",
        uri: "https://rs.example.com/api?page=2",
        with_token: true,
        proof: concat!(
            "eyJhbGciOiJQUzM4NCIsInR5cCI6ImRwb3Arand0IiwiandrIjp7Imt0eSI6IlJTQSIsIm4iOiJv",
            "U1JYWkowbnQzWXNFR1VuSTh2YWFrRkNNbmE3akdicXpEWEg5Q2VnVHBxVDdXT2NsdWh2NU4xM1FR",
            "QWt4SnZDZFp3WHdDSVA1elZ2Nm5rM3BheDVGM21ubTA4cGEtOGhlM1ZlRU10ay1ORUZER2pHaUps",
            "N185WVdaT0lnR29pcUVlcXVERU1PSFpLeGowcWJUNTVzUV8tTnk3bmVDOGRsOFBPb29mSG84UFBf",
            "MlBkZmc0MG5Mb2ZaX3BpRXRZaDc0QVp1cFVMQjZqMUljbDBhRE5jaXMyRkRuZUpKaUtUUzhyNUpj",
            "OEpDR2RXOTVsdDluSUs0V0FiWFJrT2psczlNczhvcXlrbGJUbmdHV25KbF9HT0RLNHpaTnJiV2dz",
            "bFQ3UjJrRGZhNUY5SnVKNUVxMUsxaTJZVFR2cVRyOE1zWEZzVFcyRDdjVXdxYUk5eU5pYjNHOHci",
            "LCJlIjoiQVFBQiJ9fQ.eyJodG0iOiJHRVQiLCJodHUiOiJodHRwczovL3JzLmV4YW1wbGUuY29tL",
            "2FwaSIsImF0aCI6ImZVSHlPMnIyWjNEWjUzRXNOcldCYjB4V1hvYU55NTlJaUtDQXFrc21RRW8iL",
            "CJub25jZSI6ImV5SjdTX3pHLmV5SkgwLVouSFg0dy03diIsImp0aSI6ImFlNmJlYTg0LTUxZjYtN",
            "DYxYi1hM2VlLWZkZDI5MjkxMmQzYSIsImlhdCI6MTc5NjM3MDkzNn0.D4h8MgvnEPn6STVDQHXC0",
            "xmcJnZc3hf99Hz2MJaUzaBVKpkfNHAEQ_zOk6yZadJTHDoRanNWfk501xkjC1YgpJ8CAuWGh-o31",
            "O3zV3Xvu6P23KmlzJfey3bePCAtl9qafjYlWHIITVt5GEUHK1e0eC2H7uuCV8x5Rc1asaxQxFAmt",
            "yypsou49JlhQ_YE7sJSGFd1NYp6k1yz9ZFIZgvJjzD_Ym_2_0TKj4t4TcoOEshrsnAnb-k__B2jt",
            "E5BGXRdcVoTQ6twLkLtgmvc6KlMibMsebyX_ShP1ElGwuoPAaEgu7bhneto1ihqmKjPefVHaFpuv",
            "wTrPYhfJcb-Lt79sQ",
        ),
    },
    Vector {
        lib: "jose",
        alg: "PS512",
        jkt: "gMIzrcybvAq6sZrNgL0zbvL6QJkST3FGjjkm1VVDPpw",
        method: "GET",
        uri: "https://rs.example.com/api?page=2",
        with_token: true,
        proof: concat!(
            "eyJhbGciOiJQUzUxMiIsInR5cCI6ImRwb3Arand0IiwiandrIjp7Imt0eSI6IlJTQSIsIm4iOiIy",
            "bjJBTHZsT3A0T0dJc1NJdTg0M21fRk9XakZ1Y0ZrVUtRcWNRaF9fMjJfWmZod1VneXdPNkZKa2M2",
            "TmJtRk9zUEtPd0N2UDBPUWtab3YwNE5oQ0YydXhDZno5SG1LZ2l6NHdUNmtXUERLdHJfYVVwSjRk",
            "cjl4cnl5cnpnUHBCdXVfOTE3TWtlYnNFQ0I1YVRDSVpwNDRKc1A4REd2b3hCbERKc1RRTWgxeENq",
            "WF9ydER1OXJOeVAyc1lMMWxnYTE3YmZvRWJjLWhPU2FwU0RBTzBOVDZBb3pPNVlaSUt2Qi03bFAw",
            "eTFhaDJRcDl1MjFSQzY0T0RRVmpPaG5KbUc3c0lkTklKRGZDa1hxYmdnWUZHaHYteFg1OU9DOFN6",
            "aXdWYkdGWlhWcm9yNjVuSWRzeFUtNHZiaG80Y3pXaVFhVWJQQzJsVDNrVHNfeGR2VVJaUlh2b2lC",
            "dWdZQ05DaElpc1p6bWlCQXAtdld6bjFtZlhKVXVza2Uwd0dua09iQ1RuQUxVRENDX0JkYXVLLWti",
            "eHlvbDFzaHJPM0V3SzhpZGxlTUE3eUxnMlpzNU1wZlBWSFprQzRwUnBTTTZlMklLNkNneXY0REpv",
            "bGYxUGh4VU9YT3Q2Z0hmMng3MWFNQXpQWDZ5V000Snl1RHRYTUxjX2hadEhUQlk4b28xQnQ3SFhn",
            "Qi1lTW14dzJNRUFkeDUyakZRek52ZTdneFJndGtKQVAyNGRsS1ZZSW9xdUp3Xzl5S0dseS1yLXZU",
            "aHFkOGpIaHNNVm9PYkwwVmVEM2dMc2RCcU5wbUtXSVBsa2hUYWxOVHI3QUdRUHFqcHBnVlBjWVhF",
            "NUlITlV0cHZlNTM0TXl0STNqM2tLTGtBMVg0d1JyZFgwM3RmQXRNck5LazY2TXNKd3RxaGhYVSIs",
            "ImUiOiJBUUFCIn19.eyJodG0iOiJHRVQiLCJodHUiOiJodHRwczovL3JzLmV4YW1wbGUuY29tL2F",
            "waSIsImF0aCI6ImZVSHlPMnIyWjNEWjUzRXNOcldCYjB4V1hvYU55NTlJaUtDQXFrc21RRW8iLCJ",
            "ub25jZSI6ImV5SjdTX3pHLmV5SkgwLVouSFg0dy03diIsImp0aSI6IjdhNDBjOWU1LWI2NTctNDE",
            "4OC05ODM0LTJkODU2Yzc5NWIwYiIsImlhdCI6MTc5NjM3MDkzNn0.CvHRfgZjR9vmmJROhng0oDL",
            "XtYTN7KsXxZywssq10hNvug4RYL2nRHmAnyB0a59L_mnlSQU3UwcfHkWPO71EuuVDAa4AFmWP0_K",
            "0Q1E0I9tkmKGdrtQynenAyXLIBo3OLwzdtVmxGhuJVWlFV2glFt9yZ5eyXU30F6RbtyNkAx95TtF",
            "s3KKq76uhwRVapURBxRf7gRCJ9CAcrzWLvEe_62nkftYTYD3Melb0ceV3tcjKypndFN5QgLKWnS-",
            "jz8gXbrOQCByuYqwAk9Qxcfs_F1MfyDdoUpgJb08HpmtL62Y3wvtgyiywVahwSTTkaV9LbZDSVuY",
            "YX2hiGF6Ppo_VfhdAieYXa504QnobdFKAoDveH5l2JRVnCRZJPVuxQd2RJZW4gEQs-7lm7Y7sB44",
            "3vDZT_AYg-pRoQL9GLeIgul_Bz0UA1KeTLhqlaU14jbsi3IM0YEB3H2lvxgoIn6kGPDaqltd8FFo",
            "KdLU7xXyMjU4ZI17zCfdg2IvlOF9KLlbBnIOL4e5mzJbayIqUiNlevSB4ozLvfq_bDxWKBD0ugeS",
            "nmkIMjsstuzQX1rkMQZWA50EAXNFnW_0w7jSqUXpDxOWRg7nXmL_DRj0l5RD80GZzn3jwt7nGvhE",
            "MTUx5QP2fzoofHt9psWXGvccsYYxXKyUtESqgVCO3gMVAVJ5CFCM",
        ),
    },
    Vector {
        lib: "jose",
        alg: "RS384",
        jkt: "Ao7coAY_B8S6_RLlC4W9Dr7-OqqPl0zWHQ7Yf03S-rk",
        method: "GET",
        uri: "https://rs.example.com/api?page=2",
        with_token: true,
        proof: concat!(
            "eyJhbGciOiJSUzM4NCIsInR5cCI6ImRwb3Arand0IiwiandrIjp7Imt0eSI6IlJTQSIsIm4iOiIy",
            "YmlXc2FtTk5URnpfSTVfQUI0Ymx2M0RhSkdUWTcteDhZWkJ1d1p6OFhlc2dnNl9zbXdjTXcycUJY",
            "bzNaYk95eWRPQkN4ZG9wUVdURjV2MlcybjljMHlwdEdkdXNrR0JhVWozOVFhN05STUNGeHhUQzZr",
            "aUxIdVM0TG54NDMtR1gtd0pVSmlCWTVMVVptcjBpcHZKUWZKM2tkREsya1VLMnJSdTRmMzYxQUhI",
            "a3F3MGJ0eFhPbDlmcHoweDVfQkxRS2ludXJPMllkd3ByMHN1a2QwczFkZGxVck1QMkZ4MjU3VzN0",
            "ZXpRZTR5WWM1cU0zazRJZFdCYkxFZDZ1TlpOQzFvaGhyMnhuRW1lNEhBY1BQZE9KaU9vVDZ6bVkx",
            "SlFkX0g3T0prSHh5MDljN1ZjVTAyRW9FZ2s3RHRvS3NxSk1jQ2htVDBfbWNieTJNYmRCWjYwUFEi",
            "LCJlIjoiQVFBQiJ9fQ.eyJodG0iOiJHRVQiLCJodHUiOiJodHRwczovL3JzLmV4YW1wbGUuY29tL",
            "2FwaSIsImF0aCI6ImZVSHlPMnIyWjNEWjUzRXNOcldCYjB4V1hvYU55NTlJaUtDQXFrc21RRW8iL",
            "CJub25jZSI6ImV5SjdTX3pHLmV5SkgwLVouSFg0dy03diIsImp0aSI6IjgxNjdlZWE5LThjMDItN",
            "DQ0Ny1hZjNlLTVmODhlYTc3OTE3YSIsImlhdCI6MTc5NjM3MDkzNn0.0BR9m8L3D3ocAm_HgLiGv",
            "9QgmxwPOvY41SChaUncqk2uGJy1g-WLuKnPk_hWZjrnYmf9mj-uUxHhTI_Acx4A-Y2BG-CfLHUo_",
            "yrmmC0CTQ0uTnmbh1NrivbFDuzPXLpcps72xQM5unSAhxaOhYr03Fdz5UrbpAZ_RXyoFKSXbBvHL",
            "NqROs4x1HBD3U81s0LUGvfh0MJx2bc9jNfc6OEH3KzB14e9UkK54w1W4KRxi6Ve5td7X5MX0R36d",
            "YveFT2KQYeGFhtZcEONnWfD4Behjhh3QSCU6m13t7F7O9MMMoy07SVkDFP2GGl_BDzOhauSdOfXM",
            "a-YXBlLMaQehwLTcw",
        ),
    },
    Vector {
        lib: "jose",
        alg: "RS512",
        jkt: "lGWdqsIpOGc4jAS8sppwGGO6RJhTzQ9EEacJqGcQGK8",
        method: "GET",
        uri: "https://rs.example.com/api?page=2",
        with_token: true,
        proof: concat!(
            "eyJhbGciOiJSUzUxMiIsInR5cCI6ImRwb3Arand0IiwiandrIjp7Imt0eSI6IlJTQSIsIm4iOiJp",
            "RzN2TmFhbVJpN2xsMlh3SHNIa0tHNU55QThfejZnb18wbXUtZ3Z5YS02WDhGWkctVmdsbUVqUUky",
            "U25ldVVzOEJMOFZGQmt4c0drYUQ1Z24tcG54MnJ2NXVyT0FQQTdTejFldEp0UklDclpLdmdjOHdK",
            "WV9OS1pCVlhMTjlUMWtSQzNnRkNybzZBMkJ4ZXprckNLQnBUWDNfaXBscnFoaXJYSm5vQUpyVU53",
            "MEJXWTIzeTdtalpQbFZZZEJ6Y28zSU9RaTJFSTlnSnpGWHNYeXY1ZjhseVcwcDJMazc3MEVmbEt2",
            "VGMycVBxa1dGY0dTckM3bWxIcXNHUGZLZjBYVGljZTN0SWFMRUNxWXVzRmVEeE1HMnhWRUJueE9z",
            "TW1vNzZOYXlBQ2pBVU80ek9wbVB0Nmc4NmZnT3gyT3AxRmM5dVF0TFA2aHJZbElNWE9yeE01aGVt",
            "c1A1RFVndFhOTURKZ1VSQlVURDB3bHQzREZHRlFXejJneXQtcnRKNnE1MEpVelBrVmhPZHJPWlp5",
            "QnN6LU9oNHhSWDFMWldpZ09pZ3JGR1lhc194S1VTcE11ZkpQTVlma0hIcEkzQUo5Y3BVeFgwU1F5",
            "SDFZQV95eXdwZGtmcS1kRVpVR3hZOThQUmd3VWEzM0NvYTRDMzZWakdGX0hrMG15WVB3Nkdza2Vk",
            "ZUFiV0RNTTl0bmFiN1F5aVFxMjZOV2xzUkhWYUxfT3RHeXVRdzk0OEMyaFZhdlFlSDg5UWtMbEoz",
            "NzNJTGtiX2VGenVTU1l2UGxsMFJsQ1JaMXFsa0dJZlhyZ2JpNXRWQS1GbnpRWnNNeWFYYlFQOHE0",
            "QWF5c2pyWVh3ek5GY0VOdnVOSmpRUlN4ZzVWLVhjbi1yWlpURVhOTXdhZHdDM3VzNTU5aXlaMCIs",
            "ImUiOiJBUUFCIn19.eyJodG0iOiJHRVQiLCJodHUiOiJodHRwczovL3JzLmV4YW1wbGUuY29tL2F",
            "waSIsImF0aCI6ImZVSHlPMnIyWjNEWjUzRXNOcldCYjB4V1hvYU55NTlJaUtDQXFrc21RRW8iLCJ",
            "ub25jZSI6ImV5SjdTX3pHLmV5SkgwLVouSFg0dy03diIsImp0aSI6Ijc2YWM0MTNkLTQwMTgtNDV",
            "lNy1hYWNkLWI0ZWVmZmFkZDgwNyIsImlhdCI6MTc5NjM3MDkzNn0.SNdjPNXK1_EST-3H3GTuY6k",
            "gGTo8l_nDdlbn1QVmF_eEk4tABZ1xi5lLnEh78N55b6RmOqI59wM244TKWz0EgMDv8EfXwt8dMk_",
            "GDBrsQMuBFSM03094dRLTDSnvaZnX9ao99ZLDT3NLYXYO7lQwuPdFTuPwhwtKvLbl4F5Op-u6nTB",
            "jMkIv2dUdxSFOs-xOmHflOcD1BP0e26d2AsuUhs-ooSnsll4uGhHkUxyxFTPcWkqAqoRpoTzDZmS",
            "_lmediBx7YYYCOoLwU2dV_TgYdDbW9tDxs-r8BooPgRHxWajIlcV5WHZZHfqxYXvUXkahWIDKO6B",
            "9L6xqIUFB9xyBUhs0auHpDr7q6R6cRLgnJqxbxmxByMKpJAj3D6OJW4uR8pSMQfSQqwg3oyCzFca",
            "ujXAmIQarME-ef145y0zTUCdDnHX-c8xIE8svom7Yr4v2gd3IbB5fm1z39lAdyfwm4ATLQVk4yyO",
            "dJBtWtMaArXrWjyCtOPRKAxPUqZaRzLxG2dmgKUuLAPfJSC0mHuSHS59C-4RHRBfKDvzsj9KMQAy",
            "Yo7lVH7P9FvD-9O258JmSW3GbWwRUV2m8ZeNtDGO3mwa_xrjl-swMmxmyJG9IT4BYgaY2D5_5stM",
            "KJvrYoQwIFbjDQQB71d0uvmsmytIckXSFW5PiU2yxmG6ntWg56Jc",
        ),
    },
    Vector {
        lib: "jose",
        alg: "EdDSA",
        jkt: "53bPyTOyTqJ55CcEMFMp2bXoqiaqScErpGBMzXTNqVk",
        method: "GET",
        uri: "https://rs.example.com/api?page=2",
        with_token: true,
        proof: concat!(
            "eyJhbGciOiJFZERTQSIsInR5cCI6ImRwb3Arand0IiwiandrIjp7Imt0eSI6Ik9LUCIsImNydiI6",
            "IkVkMjU1MTkiLCJ4IjoiOWJTdmdkOGsxSG1heHBieUc4SnJBaklBemZBd1Y2SE40M0Q1RzdGR2Zu",
            "ayJ9fQ.eyJodG0iOiJHRVQiLCJodHUiOiJodHRwczovL3JzLmV4YW1wbGUuY29tL2FwaSIsImF0a",
            "CI6ImZVSHlPMnIyWjNEWjUzRXNOcldCYjB4V1hvYU55NTlJaUtDQXFrc21RRW8iLCJub25jZSI6I",
            "mV5SjdTX3pHLmV5SkgwLVouSFg0dy03diIsImp0aSI6IjQwMzlkMmYwLWFhYjMtNDA4YS1hYmYyL",
            "TUyY2FhNTVkYzY4MiIsImlhdCI6MTc5NjM3MDkzNn0.jQrtiVAmg8UCDkz0Vueu1MQS-j6OA0Q0g",
            "fs_J6S85GBceyd02mvmsRKp5ZON23Rpe49TGI9GUQbUGoHAkPbCDw",
        ),
    },
];
const PANVA_IAT: u64 = 1_796_370_936;

#[tokio::test]
async fn proofs_from_panvas_dpop_and_jose_verify() {
    let mut algs: Vec<&str> = PANVA_VECTORS.iter().map(|v| v.alg).collect();
    algs.sort_unstable();
    algs.dedup();
    let mut all: Vec<&str> = Algorithm::all().iter().map(|a| a.name()).collect();
    all.sort_unstable();
    assert_eq!(algs, all);
    let verifier = pinned(PANVA_IAT);
    for v in PANVA_VECTORS {
        let mut request = Request::new(v.method, v.uri, [v.proof]);
        if v.with_token {
            request = request.with_access_token(ACCESS_TOKEN, v.jkt);
        }
        let verified = verifier
            .verify(&request)
            .await
            .unwrap_or_else(|e| panic!("{} {}: {e:?}", v.lib, v.alg));
        assert_eq!(verified.algorithm().name(), v.alg, "{}", v.lib);
        assert_eq!(verified.jkt(), v.jkt, "{} {}", v.lib, v.alg);
    }
}

#[test]
fn request_debug_hides_the_access_token() {
    let request = Request::new("GET", "https://rs.example.com/api", ["proof"])
        .with_access_token("secret-token", "the-jkt");
    let debug = format!("{request:?}");
    assert!(!debug.contains("secret-token"), "{debug}");
    assert!(debug.contains("the-jkt"), "{debug}");
}

#[tokio::test]
async fn dpop_key_proofs_round_trip() {
    let key = DpopKey::generate().unwrap();
    let verifier = Verifier::new();
    // A token request, then a resource request with ath.
    let uri = "https://server.example.com/token";
    let proof = key.proof("POST", uri, None, None).unwrap();
    let verified = verifier
        .verify(&Request::new("POST", uri, [proof.as_str()]))
        .await
        .unwrap();
    assert_eq!(verified.jkt(), key.jkt());
    let uri = "https://rs.example.com/api/items?page=2";
    let proof = key.proof("GET", uri, Some(ACCESS_TOKEN), None).unwrap();
    let request =
        Request::new("GET", uri, [proof.as_str()]).with_access_token(ACCESS_TOKEN, verified.jkt());
    verifier.verify(&request).await.unwrap();
}

#[tokio::test]
async fn hmac_nonce_flow_with_dpop_key() {
    // RFC 9449 sections 8 and 9: a proof without a nonce gets
    // use_dpop_nonce and a nonce, and the retry with it passes.
    let verifier = Verifier::new().with_nonce_policy(HmacNonces::generate().unwrap());
    let key = DpopKey::generate().unwrap();
    let uri = "https://rs.example.com/api";
    let first = key.proof("GET", uri, None, None).unwrap();
    let error = verifier
        .verify(&Request::new("GET", uri, [first.as_str()]))
        .await
        .unwrap_err();
    assert_eq!(error.error_code(), Some("use_dpop_nonce"));
    let nonce = error.nonce().unwrap().to_owned();
    let retry = key.proof("GET", uri, None, Some(&nonce)).unwrap();
    verifier
        .verify(&Request::new("GET", uri, [retry.as_str()]))
        .await
        .unwrap();
    // A refused proof was not recorded, so it was not burnt: only the
    // retry is in the store.
    assert_eq!(verifier.replay_store().len(), 1);
}

// One negative test per check of RFC 9449 section 4.3, with proofs signed
// here so every field can be set.

const URI: &str = "https://rs.example.com/api";
const NOW: u64 = 1_765_000_000;

fn test_key() -> SigningKey {
    SigningKey::from_slice(&[0x17; 32]).unwrap()
}

fn public_jwk(key: &SigningKey) -> Value {
    let point = key.verifying_key().to_sec1_point(false);
    json!({
        "kty": "EC",
        "crv": "P-256",
        "x": Base64UrlUnpadded::encode_string(point.x().unwrap()),
        "y": Base64UrlUnpadded::encode_string(point.y().unwrap()),
    })
}

fn jkt(key: &SigningKey) -> String {
    let jwk = public_jwk(key);
    let input = format!(
        r#"{{"crv":"P-256","kty":"EC","x":{},"y":{}}}"#,
        jwk["x"], jwk["y"]
    );
    Base64UrlUnpadded::encode_string(&Sha256::digest(input.as_bytes()))
}

fn header() -> Value {
    json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": public_jwk(&test_key())})
}

fn claims() -> Value {
    json!({"jti": "jti-1", "htm": "GET", "htu": URI, "iat": NOW})
}

fn sign_with(key: &SigningKey, header: &Value, claims: &Value) -> String {
    let input = format!(
        "{}.{}",
        Base64UrlUnpadded::encode_string(header.to_string().as_bytes()),
        Base64UrlUnpadded::encode_string(claims.to_string().as_bytes())
    );
    let signature: Signature = key.sign(input.as_bytes());
    format!(
        "{input}.{}",
        Base64UrlUnpadded::encode_string(&signature.to_bytes())
    )
}

fn sign(header: &Value, claims: &Value) -> String {
    sign_with(&test_key(), header, claims)
}

async fn check(proof: &str) -> Result<oauth_dpop::verifier::VerifiedProof, VerifyError> {
    pinned(NOW).verify(&Request::new("GET", URI, [proof])).await
}

#[tokio::test]
async fn baseline_proof_passes() {
    check(&sign(&header(), &claims())).await.unwrap();
}

#[tokio::test]
async fn check_1_one_dpop_header() {
    let proof = sign(&header(), &claims());
    let verifier = pinned(NOW);
    let two = verifier
        .verify(&Request::new("GET", URI, [proof.as_str(), proof.as_str()]))
        .await;
    assert_eq!(proof_error(two), ProofError::MultipleHeaders);
    let none = verifier.verify(&Request::new("GET", URI, [])).await;
    assert_eq!(proof_error(none), ProofError::Missing);
}

#[tokio::test]
async fn check_2_a_single_well_formed_jwt() {
    let proof = sign(&header(), &claims());
    let b64 = |s: &str| Base64UrlUnpadded::encode_string(s.as_bytes());
    for bad in [
        String::new(),
        "abc".to_owned(),
        proof.rsplit_once('.').unwrap().0.to_owned(),
        format!("{proof}.x"),
        format!("{}.{}.AA", b64("[1]"), b64("{}")),
        format!("{}.{}.AA", b64("{}"), b64("not json")),
        format!("{proof}="),
        proof.replace('.', ". "),
        // Two proofs folded into one field line by a proxy.
        format!("{proof}, {proof}"),
        "a".repeat(9 * 1024),
    ] {
        assert_eq!(
            proof_error(check(&bad).await),
            ProofError::Malformed,
            "{bad}"
        );
    }
}

#[tokio::test]
async fn check_3_required_claims() {
    for name in ["jti", "htm", "htu", "iat"] {
        let mut claims = claims();
        claims.as_object_mut().unwrap().remove(name);
        let result = check(&sign(&header(), &claims)).await;
        assert_eq!(proof_error(result), ProofError::MissingClaim(name));
    }
    // Wrong types count as missing.
    for (name, value) in [
        ("jti", json!(1)),
        ("htm", json!(null)),
        ("iat", json!("1765000000")),
    ] {
        let mut claims = claims();
        claims[name] = value;
        let result = check(&sign(&header(), &claims)).await;
        assert_eq!(proof_error(result), ProofError::MissingClaim(name));
    }
    // Section 11.1: no empty or unnecessarily large jti.
    for jti in [String::new(), "j".repeat(257)] {
        let mut claims = claims();
        claims["jti"] = json!(jti);
        let result = check(&sign(&header(), &claims)).await;
        assert_eq!(proof_error(result), ProofError::InvalidJti);
    }
    // A NumericDate may have a fraction (RFC 7519 section 2).
    let mut claims = claims();
    claims["iat"] = json!(NOW as f64 + 0.5);
    check(&sign(&header(), &claims)).await.unwrap();
}

#[tokio::test]
async fn check_4_typ_is_dpop_jwt() {
    for typ in [
        json!("jwt"),
        json!("JWT"),
        json!("at+jwt"),
        json!(null),
        json!("application/jwt"),
    ] {
        let mut header = header();
        header["typ"] = typ.clone();
        let result = check(&sign(&header, &claims())).await;
        assert_eq!(proof_error(result), ProofError::InvalidType, "{typ}");
    }
    // Media types are case-insensitive and `application/` is implied (RFC
    // 7515 section 4.1.9).
    for typ in ["DPoP+JWT", "application/dpop+jwt", "Application/DPOP+jwt"] {
        let mut header = header();
        header["typ"] = json!(typ);
        check(&sign(&header, &claims())).await.unwrap();
    }
}

#[tokio::test]
async fn crit_is_refused() {
    // RFC 7515 section 4.1.11.
    let mut header = header();
    header["crit"] = json!(["exp"]);
    let result = check(&sign(&header, &claims())).await;
    assert_eq!(proof_error(result), ProofError::UnsupportedCritical);
}

#[tokio::test]
async fn check_5_alg_is_asymmetric_and_allowed() {
    for alg in [
        json!("none"),
        json!("HS256"),
        json!("es256"),
        json!(null),
        json!(256),
    ] {
        let mut header = header();
        header["alg"] = alg.clone();
        let result = check(&sign(&header, &claims())).await;
        assert_eq!(
            proof_error(result),
            ProofError::UnsupportedAlgorithm,
            "{alg}"
        );
    }
    // An unsigned JWT (RFC 7519 section 6) with alg none.
    let mut header = header();
    header["alg"] = json!("none");
    let unsigned = format!(
        "{}.{}.",
        Base64UrlUnpadded::encode_string(header.to_string().as_bytes()),
        Base64UrlUnpadded::encode_string(claims().to_string().as_bytes())
    );
    assert_eq!(
        proof_error(check(&unsigned).await),
        ProofError::UnsupportedAlgorithm
    );
    // Not allowed here.
    let verifier = pinned(NOW).with_algorithms([Algorithm::Ed25519]);
    let request_proof = sign(&self::header(), &claims());
    let result = verifier
        .verify(&Request::new("GET", URI, [request_proof.as_str()]))
        .await;
    assert_eq!(proof_error(result), ProofError::UnsupportedAlgorithm);
}

#[tokio::test]
async fn check_6_signature_verifies_with_jwk() {
    // Signed by another key than the one in jwk.
    let other = SigningKey::from_slice(&[0x29; 32]).unwrap();
    let result = check(&sign_with(&other, &header(), &claims())).await;
    assert_eq!(proof_error(result), ProofError::InvalidSignature);
    // Claims changed after signing.
    let proof = sign(&header(), &claims());
    let parts: Vec<&str> = proof.split('.').collect();
    let mut claims = claims();
    claims["htm"] = json!("POST");
    let swapped = format!(
        "{}.{}.{}",
        parts[0],
        Base64UrlUnpadded::encode_string(claims.to_string().as_bytes()),
        parts[2]
    );
    let result = pinned(NOW)
        .verify(&Request::new("POST", URI, [swapped.as_str()]))
        .await;
    assert_eq!(proof_error(result), ProofError::InvalidSignature);
}

#[tokio::test]
async fn check_7_no_private_key_in_jwk() {
    for member in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
        let mut header = header();
        header["jwk"][member] = json!("AAAA");
        let result = check(&sign(&header, &claims())).await;
        assert_eq!(proof_error(result), ProofError::PrivateKey, "{member}");
    }
    // The real private key of the test key, as a client leaking it would.
    let mut header = header();
    header["jwk"]["d"] = json!(Base64UrlUnpadded::encode_string(&[0x17; 32]));
    let result = check(&sign(&header, &claims())).await;
    assert_eq!(proof_error(result), ProofError::PrivateKey);
}

#[tokio::test]
async fn jwk_must_be_a_key_for_alg() {
    for jwk in [
        json!(null),
        json!("key"),
        json!({"kty": "EC", "crv": "P-384", "x": "AA", "y": "AA"}),
        json!({"kty": "RSA", "n": "AQAB", "e": "AQAB"}),
    ] {
        let mut header = header();
        header["jwk"] = jwk.clone();
        let result = check(&sign(&header, &claims())).await;
        assert_eq!(proof_error(result), ProofError::InvalidKey, "{jwk}");
    }
    let mut header = header();
    header.as_object_mut().unwrap().remove("jwk");
    let result = check(&sign(&header, &claims())).await;
    assert_eq!(proof_error(result), ProofError::InvalidKey);
}

#[tokio::test]
async fn check_8_htm_is_the_request_method() {
    // Methods are case-sensitive (RFC 9110 section 9.1).
    for htm in ["get", "POST", "Get", ""] {
        let mut claims = claims();
        claims["htm"] = json!(htm);
        let result = check(&sign(&header(), &claims)).await;
        assert_eq!(proof_error(result), ProofError::MethodMismatch, "{htm}");
    }
}

#[tokio::test]
async fn check_9_htu_is_the_request_uri() {
    for htu in [
        "https://rs.example.com/api/",
        "https://rs.example.com/API",
        "https://rs.example.com//api",
        "http://rs.example.com/api",
        "https://rs.example.com:8443/api",
        "https://other.example.com/api",
        "https://user@rs.example.com/api",
        "/api",
    ] {
        let mut claims = claims();
        claims["htu"] = json!(htu);
        let result = check(&sign(&header(), &claims)).await;
        assert_eq!(proof_error(result), ProofError::UriMismatch, "{htu}");
    }
    // Equal after RFC 3986 normalization, and the query and fragment are
    // ignored on both sides.
    for (htu, request_uri) in [
        (
            "HTTPS://RS.Example.COM:443/api",
            "https://rs.example.com/api?page=2",
        ),
        (
            "https://rs.example.com/./x/../api?a=b",
            "https://rs.example.com:443/%61pi#f",
        ),
    ] {
        let mut claims = claims();
        claims["htu"] = json!(htu);
        let proof = sign(&header(), &claims);
        pinned(NOW)
            .verify(&Request::new("GET", request_uri, [proof.as_str()]))
            .await
            .unwrap_or_else(|e| panic!("{htu} vs {request_uri}: {e:?}"));
    }
}

#[tokio::test]
async fn check_10_nonce_when_the_server_provides_one() {
    let nonces = HmacNonces::new(&[3; 32]);
    let issued = nonces.issue(at(NOW));
    let verifier = pinned(NOW).with_nonce_policy(nonces);
    // Section 11.3: no nonce once nonces are in use.
    let error = verifier
        .verify(&Request::new(
            "GET",
            URI,
            [sign(&header(), &claims()).as_str()],
        ))
        .await
        .unwrap_err();
    assert_eq!(error.error_code(), Some("use_dpop_nonce"));
    // Section 8: a nonce that does not match is refused the same way.
    let mut claims = claims();
    claims["nonce"] = json!("eyJ7S_zG.eyJH0-Z.HX4w-7v");
    let error = verifier
        .verify(&Request::new(
            "GET",
            URI,
            [sign(&header(), &claims).as_str()],
        ))
        .await
        .unwrap_err();
    assert!(matches!(error, VerifyError::UseNonce(_)), "{error:?}");
    // The issued nonce passes.
    claims["nonce"] = json!(issued);
    claims["jti"] = json!("jti-2");
    verifier
        .verify(&Request::new(
            "GET",
            URI,
            [sign(&header(), &claims).as_str()],
        ))
        .await
        .unwrap();
}

#[tokio::test]
async fn check_11_iat_within_the_window() {
    let max_age = Verifier::DEFAULT_MAX_AGE.as_secs();
    let leeway = Verifier::DEFAULT_LEEWAY.as_secs();
    for (iat, expected) in [
        (NOW - max_age - 1, Some(ProofError::Expired)),
        (NOW - max_age, None),
        (NOW + leeway, None),
        (NOW + leeway + 1, Some(ProofError::IssuedInFuture)),
        (0, Some(ProofError::Expired)),
    ] {
        let mut claims = claims();
        claims["iat"] = json!(iat);
        let result = check(&sign(&header(), &claims)).await;
        match expected {
            Some(error) => assert_eq!(proof_error(result), error, "iat {iat}"),
            None => {
                result.unwrap_or_else(|e| panic!("iat {iat}: {e:?}"));
            }
        }
    }
    // Negative iat.
    let mut claims = claims();
    claims["iat"] = json!(-1);
    let result = check(&sign(&header(), &claims)).await;
    assert_eq!(proof_error(result), ProofError::MissingClaim("iat"));
}

#[tokio::test]
async fn check_12_ath_and_the_bound_key() {
    let key_jkt = jkt(&test_key());
    let ath = Base64UrlUnpadded::encode_string(&Sha256::digest(ACCESS_TOKEN.as_bytes()));
    let verify = |claims: Value, bound: String| async move {
        let proof = sign(&header(), &claims);
        let request =
            Request::new("GET", URI, [proof.as_str()]).with_access_token(ACCESS_TOKEN, &bound);
        pinned(NOW).verify(&request).await
    };
    // No ath, or the hash of another token.
    let result = verify(claims(), key_jkt.clone()).await;
    assert_eq!(proof_error(result), ProofError::AccessTokenHashMismatch);
    let mut wrong = claims();
    wrong["ath"] = json!(Base64UrlUnpadded::encode_string(&Sha256::digest(b"other")));
    let result = verify(wrong, key_jkt.clone()).await;
    assert_eq!(proof_error(result), ProofError::AccessTokenHashMismatch);
    // The right ath, but the token is bound to another key: invalid_token
    // (figure 16).
    let mut right = claims();
    right["ath"] = json!(ath);
    let error = verify(right.clone(), RFC_JKT.to_owned()).await.unwrap_err();
    assert!(matches!(error, VerifyError::KeyMismatch));
    assert_eq!(error.error_code(), Some("invalid_token"));
    assert_eq!(error.description(), "Invalid DPoP key binding");
    verify(right, key_jkt).await.unwrap();
}

#[tokio::test]
async fn a_proof_is_accepted_once() {
    // Section 11.1.
    let verifier = pinned(NOW);
    let proof = sign(&header(), &claims());
    verifier
        .verify(&Request::new("GET", URI, [proof.as_str()]))
        .await
        .unwrap();
    let again = verifier
        .verify(&Request::new("GET", URI, [proof.as_str()]))
        .await;
    assert_eq!(proof_error(again), ProofError::Replayed);
    // Normalization applies to the replay key too.
    let again = verifier
        .verify(&Request::new(
            "GET",
            "HTTPS://rs.example.com:443/api?x",
            [proof.as_str()],
        ))
        .await;
    assert_eq!(proof_error(again), ProofError::Replayed);
}

#[tokio::test]
async fn refused_proofs_are_not_recorded() {
    // A proof refused for its nonce is not recorded, so the replay store
    // only fills with proofs that passed every other check.
    let store = Arc::new(MemoryReplayStore::new());
    let strict = pinned(NOW)
        .with_replay_store(store.clone())
        .with_nonce_policy(HmacNonces::new(&[4; 32]));
    let lenient = pinned(NOW).with_replay_store(store.clone());
    let proof = sign(&header(), &claims());
    strict
        .verify(&Request::new("GET", URI, [proof.as_str()]))
        .await
        .unwrap_err();
    // Refused for its signature, its htu, its age: not recorded either.
    let mut late = claims();
    late["iat"] = json!(0);
    lenient
        .verify(&Request::new("GET", URI, [sign(&header(), &late).as_str()]))
        .await
        .unwrap_err();
    assert!(store.is_empty());
    lenient
        .verify(&Request::new("GET", URI, [proof.as_str()]))
        .await
        .unwrap();
    assert_eq!(store.len(), 1);
}

#[tokio::test]
async fn check_does_not_record_and_record_does_once() {
    // A token endpoint checks the proof, validates the grant, then records.
    let verifier = pinned(NOW);
    let proof = sign(&header(), &claims());
    let request = Request::new("GET", URI, [proof.as_str()]);
    let first = verifier.check(&request).await.unwrap();
    let second = verifier.check(&request).await.unwrap();
    assert_eq!(first.jkt(), jkt(&test_key()));
    assert!(verifier.replay_store().is_empty());
    let verified = verifier.record(first).await.unwrap();
    assert_eq!(verified.jti(), "jti-1");
    // Section 11.1: the second copy of the same proof is a replay.
    let replay = verifier.record(second).await;
    assert_eq!(proof_error(replay), ProofError::Replayed);
}

#[tokio::test]
async fn a_late_record_is_refused_rather_than_forgotten() {
    // Section 11.1: the jti is kept for the window in which the proof is
    // accepted. Here the window closes 60 s after iat and the entry lives
    // a second longer.
    let now = Arc::new(AtomicU64::new(NOW + 59));
    let clock = now.clone();
    let verifier = Verifier::new().with_clock(move || at(clock.load(Ordering::SeqCst)));
    let proof = sign(&header(), &claims());
    let request = Request::new("GET", URI, [proof.as_str()]);
    let first = verifier.check(&request).await.unwrap();
    now.store(NOW + 60, Ordering::SeqCst);
    let second = verifier.check(&request).await.unwrap();
    let third = verifier.check(&request).await.unwrap();
    // Recorded at the edge: stored, and the copy is a replay.
    verifier.record(first).await.unwrap();
    assert_eq!(
        proof_error(verifier.record(second).await),
        ProofError::Replayed
    );
    // Once the entry would expire at once, recording would forget the
    // proof, so a copy checked in time could pass.
    now.store(NOW + 61, Ordering::SeqCst);
    assert_eq!(
        proof_error(verifier.record(third).await),
        ProofError::Expired
    );
}

#[tokio::test]
async fn request_uris_with_dot_segments_are_refused() {
    // The proof is for /api, which /x/../api normalizes to (RFC 3986
    // section 6.2.2.3), but a server routes on the path as sent.
    let proof = sign(&header(), &claims());
    for uri in [
        "https://rs.example.com/x/../api",
        "https://rs.example.com/x/%2E%2E/api",
        "https://rs.example.com/./api",
    ] {
        let result = pinned(NOW)
            .verify(&Request::new("GET", uri, [proof.as_str()]))
            .await;
        assert!(
            matches!(result, Err(VerifyError::InvalidRequestUri)),
            "{uri}: {result:?}"
        );
    }
}

#[tokio::test]
async fn raw_utf8_in_the_path_matches_its_percent_encoding() {
    // http::Uri and hyper pass raw UTF-8 in the path through; it is the
    // URI of its percent-encoded form (RFC 3987 section 3.1).
    let mut claims = claims();
    claims["htu"] = json!("https://rs.example.com/caf%C3%A9");
    let proof = sign(&header(), &claims);
    pinned(NOW)
        .verify(&Request::new(
            "GET",
            "https://rs.example.com/caf\u{e9}",
            [proof.as_str()],
        ))
        .await
        .unwrap();
}

#[tokio::test]
async fn request_uris_as_http_stacks_send_them() {
    // `http::Uri` and reqwest leave `|`, `{`, `}` and `^` unencoded in the
    // query, which check 9 ignores, and `|` in the path.
    let proof = sign(&header(), &claims());
    pinned(NOW)
        .verify(&Request::new(
            "GET",
            "https://rs.example.com/api?q=a|b&f={x}&c=^",
            [proof.as_str()],
        ))
        .await
        .unwrap();
    let mut claims = claims();
    claims["htu"] = json!("https://rs.example.com/a%7Cb");
    let proof = sign(&header(), &claims);
    pinned(NOW)
        .verify(&Request::new(
            "GET",
            "https://rs.example.com/a|b",
            [proof.as_str()],
        ))
        .await
        .unwrap();
}

#[tokio::test]
async fn authorities_rfc_3986_refuses_do_not_match() {
    // RFC 3986 section 3.2: one port, and only an IP literal in brackets.
    for htu in [
        "https://rs.example.com:8443:443/api",
        "https://[rs.example.com]/api",
    ] {
        let mut claims = claims();
        claims["htu"] = json!(htu);
        let proof = sign(&header(), &claims);
        let result = pinned(NOW)
            .verify(&Request::new(
                "GET",
                "https://rs.example.com:8443/api",
                [proof.as_str()],
            ))
            .await;
        assert_eq!(proof_error(result), ProofError::UriMismatch, "{htu}");
    }
}

struct FailingStore;

impl ReplayStore for FailingStore {
    async fn insert(&self, _entry: ReplayEntry) -> Result<bool, BoxError> {
        Err("connection refused".into())
    }
}

#[tokio::test]
async fn store_failures_and_a_full_store_are_unavailable() {
    let proof = sign(&header(), &claims());
    let error = pinned(NOW)
        .with_replay_store(FailingStore)
        .verify(&Request::new("GET", URI, [proof.as_str()]))
        .await
        .unwrap_err();
    assert!(matches!(error, VerifyError::Unavailable(_)), "{error:?}");
    assert_eq!(error.error_code(), None);
    assert!(error.to_string().contains("connection refused"));

    let full = pinned(NOW).with_replay_store(MemoryReplayStore::with_capacity(0));
    let error = full
        .verify(&Request::new("GET", URI, [proof.as_str()]))
        .await
        .unwrap_err();
    assert!(matches!(error, VerifyError::Unavailable(_)), "{error:?}");
}

struct BadNonces;

impl NoncePolicy for BadNonces {
    async fn check(&self, _request: NonceRequest<'_>) -> Result<NonceOutcome, BoxError> {
        Ok(NonceOutcome::UseNonce {
            nonce: "bad\r\nX-Injected: 1".to_owned(),
        })
    }
}

#[tokio::test]
async fn nonces_without_nonce_syntax_are_not_sent() {
    // RFC 9449 section 8.1; such a value could not go in a header.
    let proof = sign(&header(), &claims());
    let error = pinned(NOW)
        .with_nonce_policy(BadNonces)
        .verify(&Request::new("GET", URI, [proof.as_str()]))
        .await
        .unwrap_err();
    assert!(matches!(error, VerifyError::Unavailable(_)), "{error:?}");
}

#[tokio::test]
async fn request_uri_must_be_absolute() {
    let proof = sign(&header(), &claims());
    for uri in [
        "/api",
        "rs.example.com/api",
        "https://user@rs.example.com/api",
    ] {
        let error = pinned(NOW)
            .verify(&Request::new("GET", uri, [proof.as_str()]))
            .await
            .unwrap_err();
        assert!(matches!(error, VerifyError::InvalidRequestUri), "{uri}");
    }
}

#[tokio::test]
async fn huge_windows_do_not_overflow() {
    let verifier = pinned(NOW)
        .with_max_age(Duration::MAX)
        .with_leeway(Duration::MAX);
    let mut claims = claims();
    claims["iat"] = json!(0);
    let proof = sign(&header(), &claims);
    verifier
        .verify(&Request::new("GET", URI, [proof.as_str()]))
        .await
        .unwrap();
    let again = verifier
        .verify(&Request::new("GET", URI, [proof.as_str()]))
        .await;
    assert_eq!(proof_error(again), ProofError::Replayed);
}

#[test]
fn verify_future_is_send_with_dyn_store() {
    fn assert_send<T: Send>(_: T) {}
    let store: Arc<dyn DynReplayStore> = Arc::new(MemoryReplayStore::new());
    let verifier = Verifier::new().with_replay_store(store);
    let request = Request::new("GET", URI, ["x"]);
    assert_send(verifier.verify(&request));
}
