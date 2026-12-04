use std::fmt;

/// A JWS algorithm a DPoP proof can be signed with.
///
/// RFC 9449 section 4.2: `alg` is "an identifier for a JWS asymmetric
/// digital signature algorithm" from the IANA JOSE registry, never `none`
/// or a MAC. These are the algorithms Keycloak accepts for DPoP proofs. A
/// [`Verifier`](super::Verifier) accepts all of them unless told otherwise
/// with [`Verifier::with_algorithms`](super::Verifier::with_algorithms).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// `ES256`: ECDSA with P-256 and SHA-256 (RFC 7518 section 3.4).
    Es256,
    /// `ES384`: ECDSA with P-384 and SHA-384 (RFC 7518 section 3.4).
    Es384,
    /// `ES512`: ECDSA with P-521 and SHA-512 (RFC 7518 section 3.4).
    Es512,
    /// `PS256`: RSASSA-PSS with SHA-256 (RFC 7518 section 3.5).
    Ps256,
    /// `PS384`: RSASSA-PSS with SHA-384 (RFC 7518 section 3.5).
    Ps384,
    /// `PS512`: RSASSA-PSS with SHA-512 (RFC 7518 section 3.5).
    Ps512,
    /// `RS256`: RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518 section 3.3).
    Rs256,
    /// `RS384`: RSASSA-PKCS1-v1_5 with SHA-384 (RFC 7518 section 3.3).
    Rs384,
    /// `RS512`: RSASSA-PKCS1-v1_5 with SHA-512 (RFC 7518 section 3.3).
    Rs512,
    /// `Ed25519`: EdDSA with the Ed25519 parameter set (RFC 9864).
    Ed25519,
    /// `EdDSA` with an Ed25519 key (RFC 8037), the polymorphic value that
    /// RFC 9864 deprecates in favor of `Ed25519`. Clients written before
    /// RFC 9864 still send it; Ed448 keys are not supported.
    EdDsa,
}

/// Every algorithm, in the order a server lists them in `algs`.
const ALL: &[Algorithm] = &[
    Algorithm::Es256,
    Algorithm::Es384,
    Algorithm::Es512,
    Algorithm::Ps256,
    Algorithm::Ps384,
    Algorithm::Ps512,
    Algorithm::Rs256,
    Algorithm::Rs384,
    Algorithm::Rs512,
    Algorithm::Ed25519,
    Algorithm::EdDsa,
];

impl Algorithm {
    /// Every supported algorithm.
    pub fn all() -> &'static [Algorithm] {
        ALL
    }

    /// The `alg` value, such as `ES256`.
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Es256 => "ES256",
            Algorithm::Es384 => "ES384",
            Algorithm::Es512 => "ES512",
            Algorithm::Ps256 => "PS256",
            Algorithm::Ps384 => "PS384",
            Algorithm::Ps512 => "PS512",
            Algorithm::Rs256 => "RS256",
            Algorithm::Rs384 => "RS384",
            Algorithm::Rs512 => "RS512",
            Algorithm::Ed25519 => "Ed25519",
            Algorithm::EdDsa => "EdDSA",
        }
    }

    /// The algorithm with the `alg` value `name`. `alg` values are
    /// case-sensitive (RFC 7515 section 4.1.1), so `es256` is not `ES256`.
    pub fn from_name(name: &str) -> Option<Self> {
        ALL.iter().copied().find(|alg| alg.name() == name)
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for &alg in Algorithm::all() {
            assert_eq!(Algorithm::from_name(alg.name()), Some(alg));
        }
    }

    #[test]
    fn rejects_none_mac_and_case_variants() {
        // RFC 9449 section 4.3, check 5: not `none`, not a MAC.
        for name in [
            "none", "HS256", "HS384", "HS512", "es256", "ED25519", "Ed448", "",
        ] {
            assert_eq!(Algorithm::from_name(name), None, "{name}");
        }
    }
}
