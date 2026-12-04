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
nonces (`examples/bluesky.rs`). The verifier and the tower layer for
resource servers come next.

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
