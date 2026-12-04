//! OAuth 2.0 Demonstrating Proof of Possession (DPoP), [RFC 9449].
//!
//! DPoP binds an access token to a key pair held by the client. The client
//! signs a short-lived JWT (a *DPoP proof*) for every request, and the
//! server accepts the token only together with a valid proof made with the
//! key the token is bound to, so a leaked token alone is useless.
//!
//! Nothing is implemented yet.
//!
//! [RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449
