# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-04

### Added

- `verifier` feature: `verifier::Verifier`, which checks DPoP proofs on the
  server side with the twelve checks of RFC 9449 section 4.3: the `typ`,
  `alg` and `jwk` headers (private keys refused from the raw JSON), the
  signature, `htm`, `htu` after RFC 3986 normalization (refusing request
  URIs with `.` or `..` path segments, which a server would route
  differently), `iat` within a configurable window, and at protected resources `ath` and the key the
  access token is bound to. It accepts ES256, ES384, ES512, PS256, PS384,
  PS512, RS256, RS384, RS512 and Ed25519 (also as `EdDSA`), and returns the
  proof's JWK thumbprint for `cnf.jkt`. Errors map to `invalid_dpop_proof`,
  `invalid_token` and `use_dpop_nonce`.
- `verifier::ReplayStore`, recording each accepted proof once (RFC 9449
  section 11.1) only after every other check passed, with
  `MemoryReplayStore`, which refuses new proofs when full instead of
  evicting live ones. `Verifier::check` and `Verifier::record` split the
  two, so that a token endpoint records a proof only once the client and
  the grant are valid and requests without them cannot fill the store.
- `verifier::NoncePolicy` for server nonces (RFC 9449 sections 8, 9 and
  11.3), with `HmacNonces`: stateless nonces that servers sharing a secret
  all accept, rotated on successful responses.
- The traits use native `async fn`; the sealed `DynReplayStore`,
  `DynNoncePolicy` and `DynTokenValidator` allow choosing an
  implementation at run time.
- `tower` feature: `tower::DpopLayer`, a tower layer for resource servers
  (axum, tonic, hyper). A `TokenValidator` the server supplies validates
  the access token, with the request at hand, and says which key it is
  bound to; the layer checks the
  proof against that key and puts an `Authenticated` with the principal in
  the request's extensions. Refused requests get the responses of RFC 9449
  sections 7.1, 7.2 and 9: `401` with `WWW-Authenticate: DPoP` and
  `invalid_token`, `invalid_dpop_proof` or `use_dpop_nonce` plus
  `DPoP-Nonce`, and `400 invalid_request` for more than one
  `Authorization` header. Scheme names are case-insensitive. Bearer tokens
  can be accepted alongside (`accept_bearer`), and a DPoP-bound token sent
  as `Bearer` is then refused. The URI clients sign comes from a
  configured external URL; a proxy's `Forwarded` or `X-Forwarded-*` count
  only with `trust_proxy_headers`, which names the one header family to
  read and refuses a malformed `Forwarded`. A new nonce from the nonce
  policy goes out in `DPoP-Nonce` with `Cache-Control: no-store` on
  successful responses.
- `examples/axum.rs`: an axum resource server with `DpopLayer` and server
  nonces, and a client that calls it.
- The documentation on docs.rs marks the items each feature adds, and the
  README shows the client, resource server and authorization server sides.

### Fixed

- `DpopKey::proof` and `ProtectedResourceAuth` no longer refuse a URI with
  characters outside RFC 3986 in its query or fragment, such as the
  `?q=a|b` reqwest sends: `htu` leaves both out. They now refuse an
  authority with more than one port or with brackets around something
  other than an IPv6 address.

## [0.1.0] - 2026-12-04

### Added

- `DpopKey`: an ES256 (P-256) DPoP key, generated or loaded from PKCS#8 PEM,
  with its public JWK, its RFC 7638 thumbprint (`jkt()`, for `dpop_jkt`) and
  `proof()`, which signs a DPoP proof for a request (RFC 9449 section 4.2).
- `oauth2` feature: `DpopHttpClient`, a wrapper for any `oauth2` 5
  `AsyncHttpClient` or `SyncHttpClient` that adds a DPoP proof to every
  request, keeps the latest `DPoP-Nonce` per server and retries once on
  `use_dpop_nonce` (RFC 9449 sections 5 and 8), and `is_dpop_bound`, which
  checks that a token response's `token_type` is `DPoP`.
- `ProtectedResourceAuth`: the `Authorization: DPoP` and `DPoP` (with `ath`) header
  values for requests to protected resources, for any HTTP client, and
  `observe_response`, which keeps resource server nonces and reports a `401`
  `use_dpop_nonce` challenge to retry (RFC 9449 sections 7 and 9).
- `examples/bluesky.rs`: an AT Protocol OAuth login (pushed authorization
  request, code exchange) and a PDS request, all with DPoP and server nonces.

[Unreleased]: https://github.com/doxxx93/oauth-dpop/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/doxxx93/oauth-dpop/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/doxxx93/oauth-dpop/releases/tag/v0.1.0
