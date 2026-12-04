use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64UrlUnpadded, Encoding};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use super::BoxError;

/// What a [`NoncePolicy`] sees of a proof that passed every other check.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct NonceRequest<'a> {
    /// The proof's `nonce` claim, if it has one that is a string.
    pub nonce: Option<&'a str>,
    /// The JWK thumbprint of the proof's key.
    pub jkt: &'a str,
    /// The request method (`htm`).
    pub htm: &'a str,
    /// The request URI, normalized (`htu`).
    pub htu: &'a str,
    /// The verifier's current time.
    pub now: SystemTime,
}

/// The decision of a [`NoncePolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NonceOutcome {
    /// The nonce is acceptable, or no nonce is needed. `next` is a new
    /// nonce to send in a `DPoP-Nonce` header of the successful response,
    /// if it is time to rotate (RFC 9449 section 8.2).
    Accept {
        /// The nonce for the response's `DPoP-Nonce` header, if any.
        next: Option<String>,
    },
    /// The proof has no nonce, or one the server no longer accepts: refuse
    /// the request with `use_dpop_nonce` and send `nonce` in `DPoP-Nonce`
    /// (RFC 9449 sections 8 and 9).
    UseNonce {
        /// The nonce for the response's `DPoP-Nonce` header.
        nonce: String,
    },
}

/// Decides whether a proof's `nonce` claim is acceptable (RFC 9449
/// section 4.3, check 10).
///
/// Servers that hand out nonces keep "a window of recent nonces" (section
/// 8), refuse proofs without one once a nonce has been provided (section
/// 11.3), and answer a missing or stale nonce with `use_dpop_nonce` and a
/// fresh nonce. [`HmacNonces`] does this without shared state;
/// [`NoNonce`], the default, asks for no nonce.
///
/// Implement it with an `async fn`. For a policy chosen at run time, use
/// `Arc<dyn DynNoncePolicy>`, which implements this trait. Nonces must have
/// the syntax of RFC 9449 section 8.1 (`1*NQCHAR`); the verifier refuses to
/// send others.
pub trait NoncePolicy: Send + Sync {
    /// Checks the nonce of a proof that passed every other check.
    fn check(
        &self,
        request: NonceRequest<'_>,
    ) -> impl Future<Output = Result<NonceOutcome, BoxError>> + Send;
}

mod sealed {
    pub trait Sealed {}
}

impl<T: NoncePolicy> sealed::Sealed for T {}

/// The dyn-compatible form of [`NoncePolicy`], implemented for every
/// `NoncePolicy`. `Arc<dyn DynNoncePolicy>` and `Box<dyn DynNoncePolicy>`
/// are nonce policies.
///
/// It is sealed: implement [`NoncePolicy`] instead.
pub trait DynNoncePolicy: sealed::Sealed + Send + Sync {
    /// [`NoncePolicy::check`], with the future boxed.
    fn check_boxed<'a>(
        &'a self,
        request: NonceRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<NonceOutcome, BoxError>> + Send + 'a>>;
}

impl<T: NoncePolicy> DynNoncePolicy for T {
    fn check_boxed<'a>(
        &'a self,
        request: NonceRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<NonceOutcome, BoxError>> + Send + 'a>> {
        Box::pin(self.check(request))
    }
}

impl NoncePolicy for dyn DynNoncePolicy + '_ {
    // An `async fn`, so the future's type names the lifetimes of `self` and
    // `request` rather than their intersection, as the boxed future would.
    async fn check(&self, request: NonceRequest<'_>) -> Result<NonceOutcome, BoxError> {
        self.check_boxed(request).await
    }
}

impl<T: NoncePolicy + ?Sized> NoncePolicy for Arc<T> {
    fn check(
        &self,
        request: NonceRequest<'_>,
    ) -> impl Future<Output = Result<NonceOutcome, BoxError>> + Send {
        (**self).check(request)
    }
}

impl<T: NoncePolicy + ?Sized> NoncePolicy for Box<T> {
    fn check(
        &self,
        request: NonceRequest<'_>,
    ) -> impl Future<Output = Result<NonceOutcome, BoxError>> + Send {
        (**self).check(request)
    }
}

/// A [`NoncePolicy`] that asks for no nonce: the `nonce` claim is ignored,
/// as check 10 applies only "if the server provided a nonce value".
#[derive(Debug, Clone, Copy, Default)]
pub struct NoNonce;

impl NoncePolicy for NoNonce {
    async fn check(&self, _request: NonceRequest<'_>) -> Result<NonceOutcome, BoxError> {
        Ok(NonceOutcome::Accept { next: None })
    }
}

/// A [`NoncePolicy`] with stateless nonces: each nonce is its issue time
/// and an HMAC-SHA256 tag over it, so any server holding the same secret
/// accepts it, without shared storage.
///
/// Every proof must carry a nonce this policy issued less than its lifetime
/// ago (5 minutes by default); otherwise the verifier answers
/// `use_dpop_nonce` with a fresh one. Once a nonce is past half its
/// lifetime, successful responses carry the next one (RFC 9449 section
/// 8.2), so a busy client rarely sees `use_dpop_nonce` after its first
/// request. Since the nonce carries the server's time, a proof cannot be
/// used later than the nonce allows, whatever its `iat` (section 11.2).
///
/// Changing the secret makes every outstanding nonce stale; clients
/// recover with one `use_dpop_nonce` round trip (section 8: "this
/// situation is self-correcting").
///
/// ```
/// use std::time::Duration;
/// use oauth_dpop::verifier::{HmacNonces, Verifier};
///
/// // Load the same 32 random bytes on every server.
/// let secret = [7u8; 32];
/// let verifier = Verifier::new()
///     .with_nonce_policy(HmacNonces::new(&secret).with_lifetime(Duration::from_secs(120)));
/// ```
#[derive(Clone)]
pub struct HmacNonces {
    mac: Hmac<Sha256>,
    lifetime: Duration,
}

/// How far in the future a nonce's issue time may be, for servers whose
/// clocks differ a little.
const ISSUE_SKEW: Duration = Duration::from_secs(5);
/// The bytes of the HMAC tag kept in a nonce.
const TAG_LEN: usize = 16;

impl HmacNonces {
    /// The default nonce lifetime.
    pub const DEFAULT_LIFETIME: Duration = Duration::from_secs(300);

    /// A policy with nonces signed with `secret`, which every server that
    /// should accept them shares.
    pub fn new(secret: &[u8; 32]) -> Self {
        Self {
            mac: Hmac::new_from_slice(secret).expect("HMAC takes keys of any length"),
            lifetime: Self::DEFAULT_LIFETIME,
        }
    }

    /// A policy with a random secret, for a single server.
    pub fn generate() -> Result<Self, crate::Error> {
        let mut secret = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::fill(secret.as_mut()).map_err(|_| crate::Error::Random)?;
        Ok(Self::new(&secret))
    }

    /// Accepts nonces for `lifetime` after they are issued.
    pub fn with_lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }

    /// A new nonce issued at `now`, for servers that send one before the
    /// client asks: in a `401` challenge or a token response, say.
    pub fn issue(&self, now: SystemTime) -> String {
        let secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut nonce = [0u8; 8 + TAG_LEN];
        nonce[..8].copy_from_slice(&secs.to_be_bytes());
        nonce[8..].copy_from_slice(&self.mac_for(secs).finalize().into_bytes()[..TAG_LEN]);
        // base64url is `1*NQCHAR` (RFC 9449 section 8.1).
        Base64UrlUnpadded::encode_string(&nonce)
    }

    /// The issue time of `nonce`, if this policy issued it.
    fn issued_at(&self, nonce: &str) -> Option<SystemTime> {
        let mut bytes = [0u8; 8 + TAG_LEN];
        let decoded = Base64UrlUnpadded::decode(nonce, &mut bytes).ok()?;
        if decoded.len() != bytes.len() {
            return None;
        }
        let secs = u64::from_be_bytes(bytes[..8].try_into().expect("8 bytes"));
        // Constant-time comparison of the tag.
        self.mac_for(secs).verify_truncated_left(&bytes[8..]).ok()?;
        UNIX_EPOCH.checked_add(Duration::from_secs(secs))
    }

    /// The MAC over an issue time, with a label so the secret's tags mean
    /// nothing elsewhere.
    fn mac_for(&self, secs: u64) -> Hmac<Sha256> {
        let mut mac = self.mac.clone();
        mac.update(b"oauth-dpop nonce v1");
        mac.update(&secs.to_be_bytes());
        mac
    }
}

impl fmt::Debug for HmacNonces {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HmacNonces")
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

impl NoncePolicy for HmacNonces {
    async fn check(&self, request: NonceRequest<'_>) -> Result<NonceOutcome, BoxError> {
        let now = request.now;
        let issued_at = request.nonce.and_then(|n| self.issued_at(n));
        let age = issued_at.and_then(|issued| match now.duration_since(issued) {
            Ok(age) => Some(age),
            // Issued "later" by a server whose clock is a little ahead.
            Err(ahead) if ahead.duration() <= ISSUE_SKEW => Some(Duration::ZERO),
            Err(_) => None,
        });
        Ok(match age {
            Some(age) if age < self.lifetime => NonceOutcome::Accept {
                next: (age >= self.lifetime / 2).then(|| self.issue(now)),
            },
            _ => NonceOutcome::UseNonce {
                nonce: self.issue(now),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use super::*;
    use crate::syntax;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn check(policy: &impl NoncePolicy, nonce: Option<&str>, now: SystemTime) -> NonceOutcome {
        let request = NonceRequest {
            nonce,
            jkt: "jkt",
            htm: "GET",
            htu: "https://rs.example/",
            now,
        };
        let mut future = std::pin::pin!(policy.check(request));
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(outcome) => outcome.unwrap(),
            Poll::Pending => panic!("the policies here do not wait"),
        }
    }

    fn use_nonce(outcome: NonceOutcome) -> String {
        match outcome {
            NonceOutcome::UseNonce { nonce } => nonce,
            other => panic!("expected UseNonce, got {other:?}"),
        }
    }

    #[test]
    fn no_nonce_accepts_anything() {
        assert_eq!(
            check(&NoNonce, None, at(0)),
            NonceOutcome::Accept { next: None }
        );
        assert_eq!(
            check(&NoNonce, Some("x"), at(0)),
            NonceOutcome::Accept { next: None }
        );
    }

    #[test]
    fn hmac_nonces_have_nonce_syntax() {
        // RFC 9449 section 8.1.
        let nonce = HmacNonces::new(&[1; 32]).issue(at(1_700_000_000));
        assert!(syntax::is_nonce(&nonce), "{nonce}");
    }

    #[test]
    fn hmac_nonces_require_a_nonce() {
        // RFC 9449 sections 8 and 11.3: no nonce, or a foreign one, gets
        // use_dpop_nonce with a fresh nonce.
        let policy = HmacNonces::new(&[1; 32]);
        let now = at(1_700_000_000);
        let fresh = use_nonce(check(&policy, None, now));
        assert_eq!(
            check(&policy, Some(&fresh), now),
            NonceOutcome::Accept { next: None }
        );
        let other = HmacNonces::new(&[2; 32]).issue(now);
        use_nonce(check(&policy, Some(&other), now));
        use_nonce(check(&policy, Some("eyJ7S_zG.eyJH0-Z.HX4w-7v"), now));
        let mut tampered = fresh.clone().into_bytes();
        tampered[3] = if tampered[3] == b'A' { b'B' } else { b'A' };
        use_nonce(check(
            &policy,
            Some(std::str::from_utf8(&tampered).unwrap()),
            now,
        ));
    }

    #[test]
    fn hmac_nonces_rotate_and_expire() {
        let policy = HmacNonces::new(&[1; 32]).with_lifetime(Duration::from_secs(100));
        let nonce = policy.issue(at(1_000));
        assert_eq!(
            check(&policy, Some(&nonce), at(1_049)),
            NonceOutcome::Accept { next: None }
        );
        // Past half its lifetime: still valid, and the response carries the
        // next nonce (RFC 9449 section 8.2).
        match check(&policy, Some(&nonce), at(1_050)) {
            NonceOutcome::Accept { next: Some(next) } => {
                assert_eq!(next, policy.issue(at(1_050)));
            }
            other => panic!("expected a next nonce, got {other:?}"),
        }
        assert_eq!(
            use_nonce(check(&policy, Some(&nonce), at(1_100))),
            policy.issue(at(1_100))
        );
        // A little ahead (another server's clock) is fine, far ahead is not.
        assert!(matches!(
            check(&policy, Some(&nonce), at(996)),
            NonceOutcome::Accept { .. }
        ));
        use_nonce(check(&policy, Some(&nonce), at(990)));
    }

    #[test]
    fn debug_hides_the_secret() {
        let debug = format!("{:?}", HmacNonces::new(&[0x42; 32]));
        assert!(!debug.contains("66"), "{debug}");
        assert!(debug.contains("lifetime"));
    }

    #[test]
    fn dyn_policies_work() {
        let policy: Arc<dyn DynNoncePolicy> = Arc::new(NoNonce);
        assert_eq!(
            check(&policy, None, at(0)),
            NonceOutcome::Accept { next: None }
        );
    }
}
