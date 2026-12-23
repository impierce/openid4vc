# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.11.0](https://github.com/impierce/openid4vc/compare/oid4vc-core-v0.10.0...oid4vc-core-v0.11.0) - 2026-12-23

### Added

- [**breaking**] encrypt OpenID4VP responses for `direct_post.jwt` ([#271](https://github.com/impierce/openid4vc/pull/271))
- *(siopv2)* [**breaking**] verify Request Objects of `x509_san_dns` and `x509_hash` clients ([#267](https://github.com/impierce/openid4vc/pull/267))
- [**breaking**] sign and verify JWTs with ML-DSA `AKP` key in `jwk` header ([#265](https://github.com/impierce/openid4vc/pull/265))
- [**breaking**] sign and verify JWTs with JOSE types from IdentityKit ([#264](https://github.com/impierce/openid4vc/pull/264))

## [0.10.0](https://github.com/impierce/openid4vc/compare/oid4vc-core-v0.9.0...oid4vc-core-v0.10.0) - 2026-12-07

### Added

- *(siopv2)* verify Request Object with keys given by caller ([#254](https://github.com/impierce/openid4vc/pull/254))

### Other

- *(deps)* [**breaking**] bump `identity-kit` to 0.7, `jsonwebtoken` to 12 ([#248](https://github.com/impierce/openid4vc/pull/248))

## [0.9.0](https://github.com/impierce/openid4vc/compare/oid4vc-core-v0.8.1...oid4vc-core-v0.9.0) - 2026-11-26

### Added

- *(oid4vc-core)* check the shape of claims path pointers (OID4VCI Appendix C) ([#241](https://github.com/impierce/openid4vc/pull/241))

### Fixed

- [**breaking**] abort claims path processing (according to OID4VP 1.0 Section 7.1.1) ([#244](https://github.com/impierce/openid4vc/pull/244))

## [0.8.1](https://github.com/impierce/openid4vc/compare/oid4vc-core-v0.8.0...oid4vc-core-v0.8.1) - 2026-11-23

### Added

- keep extra claim display parameters, check OID4VCI Appendix B.3 ([#236](https://github.com/impierce/openid4vc/pull/236))

## [0.8.0](https://github.com/impierce/openid4vc/compare/oid4vc-core-v0.7.0...oid4vc-core-v0.8.0) - 2026-11-19

### Added

- *(oid4vci)* send `jwk` key proofs to issuers binding to JWK ([#221](https://github.com/impierce/openid4vc/pull/221))

### Fixed

- read `client_metadata_uri` response as metadata object ([#228](https://github.com/impierce/openid4vc/pull/228))
- [**breaking**] harden default HTTP client ([#227](https://github.com/impierce/openid4vc/pull/227))

## [0.7.0](https://github.com/impierce/openid4vc/compare/oid4vc-core-v0.6.0...oid4vc-core-v0.7.0) - 2026-11-19

### Added

- [**breaking**] add `with_http_client` to `Wallet` and `Provider` ([#225](https://github.com/impierce/openid4vc/pull/225))

## [0.6.0](https://github.com/impierce/openid4vc/compare/oid4vc-core-v0.5.0...oid4vc-core-v0.6.0) - 2026-11-11

### Dependencies

- *(deps)* [**breaking**] bump identity-kit to 0.5 ([#205](https://github.com/impierce/openid4vc/pull/205))

## [0.5.0](https://github.com/impierce/openid4vc/compare/oid4vc-core-v0.4.0...oid4vc-core-v0.5.0) - 2026-11-06

### Other

- *(deps)* [**breaking**] let application choose `jsonwebtoken` crypto backend ([#200](https://github.com/impierce/openid4vc/pull/200))

## [0.4.0](https://github.com/impierce/openid4vc/compare/oid4vc-core-v0.3.0...oid4vc-core-v0.4.0) - 2026-11-02

### Dependencies

- *(deps)* [**breaking**] update identity-kit to 0.4.0 ([#197](https://github.com/impierce/openid4vc/pull/197))

## [0.3.0](https://github.com/impierce/openid4vc/compare/oid4vc-core-v0.2.0...oid4vc-core-v0.3.0) - 2026-10-27

### Dependencies

- *(deps)* [**breaking**] update identity-kit to 0.3.0 ([#190](https://github.com/impierce/openid4vc/pull/190))

## [0.2.0](https://github.com/impierce/openid4vc/releases/tag/oid4vc-core-v0.2.0) - 2026-10-25

### Added

- expose protocol schemas with `utoipa` ([#136](https://github.com/impierce/openid4vc/pull/136))
- *(tracing)* add structured tracing instrumentation across workspace ([#134](https://github.com/impierce/openid4vc/pull/134))
- implement Interactive Authorization flow ([#127](https://github.com/impierce/openid4vc/pull/127))
- implement JWT utility functions ([#131](https://github.com/impierce/openid4vc/pull/131))
- add `CredentialStatusVerifier` trait ([#122](https://github.com/impierce/openid4vc/pull/122))
- enhance `VpToken` validation ([#121](https://github.com/impierce/openid4vc/pull/121))
- migrate OID4VCI and OID4VP to 1.0  ([#119](https://github.com/impierce/openid4vc/pull/119))
- update OpenID4VCI to Draft 15, support Authorization Code flow ([#106](https://github.com/impierce/openid4vc/pull/106))
- update `oid4vp` to draft 28 ([#98](https://github.com/impierce/openid4vc/pull/98))
- require `Debug` supertrait for `ExternalSign` and `Subject` ([#97](https://github.com/impierce/openid4vc/pull/97))
- add support for multiple signing algorithms ([#76](https://github.com/impierce/openid4vc/pull/76))
- allow for `DidMethod` with partitioned namespace ([#75](https://github.com/impierce/openid4vc/pull/75))
- make trait methods in `oid4vc-core` async ([#74](https://github.com/impierce/openid4vc/pull/74))
- add support for using multiple DID methods ([#70](https://github.com/impierce/openid4vc/pull/70))
- update SIOPv2 to WG Draft 13 ([#61](https://github.com/impierce/openid4vc/pull/61))
- update OpenID4VP to WG Draft 20 ([#62](https://github.com/impierce/openid4vc/pull/62))
- add `Clone`, `Default`, `PartialEq` implementations to several types ([#65](https://github.com/impierce/openid4vc/pull/65))
- add `Extension` trait for `SIOPv2` and `OID4VP` ([#60](https://github.com/impierce/openid4vc/pull/60))
- ExternalSign, optional endpoints, VpToken ([#55](https://github.com/impierce/openid4vc/pull/55))
- add pre-authorized code flow ([#44](https://github.com/impierce/openid4vc/pull/44))
- initial VP support ([#21](https://github.com/impierce/openid4vc/pull/21))

### Documentation

- add `AuthorizationRequest` comments ([#129](https://github.com/impierce/openid4vc/pull/129))
- add introductory documentation for all crates ([#57](https://github.com/impierce/openid4vc/pull/57))

### Fixed

- [**breaking**] fix various parser bugs and panics ([#163](https://github.com/impierce/openid4vc/pull/163))
- improve deserialization robustness and simplify generics ([#114](https://github.com/impierce/openid4vc/pull/114))
- loop through all validators to retreive the public_key ([#66](https://github.com/impierce/openid4vc/pull/66))
- deprecate async-trait for the Sign trait ([#49](https://github.com/impierce/openid4vc/pull/49))

### Other

- *(oid4vp)* [**breaking**] validate VP tokens with IdentityKit ([#173](https://github.com/impierce/openid4vc/pull/173))
- [**breaking**] replace `did-key` with IdentityKit's `did:key` ([#172](https://github.com/impierce/openid4vc/pull/172))
- [**breaking**] replace `derivative`, `paste` and `lazy_static` ([#171](https://github.com/impierce/openid4vc/pull/171))
- [**breaking**] replace `did_url` with IdentityKit's `Did` ([#170](https://github.com/impierce/openid4vc/pull/170))
- *(deps)* [**breaking**] update all dependencies to latest versions ([#164](https://github.com/impierce/openid4vc/pull/164))
- reference workspace license ([#117](https://github.com/impierce/openid4vc/pull/117))
- pin identity dependencies to v1.6.0-beta.2 ([#103](https://github.com/impierce/openid4vc/pull/103))
