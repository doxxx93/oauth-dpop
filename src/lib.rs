//! OAuth 2.0 Demonstrating Proof of Possession (DPoP), [RFC 9449].
//!
//! DPoP binds an access token to a key pair held by the client. The client
//! signs a short-lived JWT (a *DPoP proof*) for every request, and the
//! server accepts the token only together with a valid proof made with the
//! key the token is bound to, so a leaked token alone is useless.
//!
//! This crate covers the client side: [`DpopKey`] creates proofs.
//!
//! [RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449

mod error;
mod key;
mod syntax;

pub use error::Error;
pub use key::DpopKey;
