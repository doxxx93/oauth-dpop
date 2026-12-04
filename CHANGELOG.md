# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/doxxx93/oauth-dpop/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/doxxx93/oauth-dpop/releases/tag/v0.1.0
