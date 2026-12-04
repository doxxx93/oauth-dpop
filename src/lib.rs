//! OAuth 2.0 Demonstrating Proof of Possession (DPoP), [RFC 9449].
//!
//! DPoP binds an access token to a key pair held by the client. The client
//! signs a short-lived JWT (a *DPoP proof*) for every request, and the
//! server accepts the token only together with a valid proof made with the
//! key the token is bound to, so a leaked token alone is useless.
//!
//! On the client side:
//!
//! - [`DpopKey`] holds the key and creates proofs.
//! - [`ProtectedResourceAuth`] makes the headers for requests to protected resources
//!   and follows the nonces resource servers send.
//! - With the `oauth2` feature, [`oauth2::DpopHttpClient`] adds proofs to
//!   the [`oauth2`](::oauth2) crate's token requests.
//!
//! On the server side, with the `verifier` feature:
//!
//! - [`verifier::Verifier`] checks proofs at token endpoints and protected
//!   resources, with replay detection and server nonces.
//! - With the `tower` feature, [`tower::DpopLayer`] protects the routes of
//!   a resource server (axum, tonic, hyper) and answers with the errors
//!   RFC 9449 describes.
//!
//! [RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449

#![cfg_attr(docsrs, feature(doc_cfg))]

mod challenge;
mod error;
mod key;
mod nonce;
mod resource;
mod syntax;

#[cfg(feature = "oauth2")]
pub mod oauth2;
#[cfg(feature = "tower")]
pub mod tower;
#[cfg(feature = "verifier")]
pub mod verifier;

pub use error::Error;
pub use key::DpopKey;
pub use resource::{ProtectedResourceAuth, ResourceHeaders};

// Compiles the examples in README.md.
#[cfg(all(doctest, feature = "oauth2", feature = "tower"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
