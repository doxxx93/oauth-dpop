# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `DpopKey`: an ES256 (P-256) DPoP key, generated or loaded from PKCS#8 PEM,
  with its public JWK, its RFC 7638 thumbprint (`jkt()`, for `dpop_jkt`) and
  `proof()`, which signs a DPoP proof for a request (RFC 9449 section 4.2).
