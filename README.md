# oauth-dpop

OAuth 2.0 Demonstrating Proof of Possession (DPoP, [RFC 9449]) for Rust:
creating and verifying DPoP proofs, a wrapper for the [`oauth2`] crate's
HTTP clients, and a tower layer for resource servers.

## Status

The client side (0.1) works:

- `DpopKey`: ES256 keys (generated or PKCS#8 PEM), the JWK thumbprint for
  `dpop_jkt`, and DPoP proofs.
- `ProtectedResourceAuth`: the `Authorization: DPoP` and `DPoP` headers for requests
  to protected resources, with resource server nonces.
- The `oauth2` feature: `DpopHttpClient`, which adds proofs to the `oauth2`
  crate's token requests and retries on `use_dpop_nonce`.

It is tested against the RFC 9449 examples, against Keycloak 26.4 and 26.8
(`tests/keycloak.rs`), and against Bluesky, whose servers require DPoP
nonces (`examples/bluesky.rs`).

The server side is in progress, unreleased:

- The `verifier` feature: `Verifier`, the checks of RFC 9449 section 4.3
  for token endpoints and protected resources, with replay detection and
  server nonces. It accepts ES256/384/512, PS256/384/512, RS256/384/512
  and Ed25519, and is tested against the RFC examples and against proofs
  for every algorithm from OpenSSL and from panva's `dpop` and `jose`
  (the JavaScript libraries most clients use).

- The `tower` feature: `DpopLayer`, a tower layer for resource servers
  (axum, tonic, hyper) that validates the access token through a
  `TokenBinding` the server supplies, checks the proof with the
  `Verifier`, and answers refused requests as RFC 9449 sections 7.1, 7.2
  and 9 describe. It is tested against Keycloak 26.4 and 26.8 tokens,
  introspected through Keycloak; `examples/axum.rs` runs it in an axum
  server.

## Install

```sh
cargo add oauth-dpop
# With the wrapper for the oauth2 crate:
cargo add oauth-dpop --features oauth2
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

[RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449
[`oauth2`]: https://crates.io/crates/oauth2
