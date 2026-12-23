# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.13.0](https://github.com/impierce/openid4vc/compare/oid4vp-v0.12.0...oid4vp-v0.13.0) - 2026-12-23

### Added

- [**breaking**] encrypt OpenID4VP responses for `direct_post.jwt` ([#271](https://github.com/impierce/openid4vc/pull/271))
- *(siopv2)* [**breaking**] verify Request Objects of `x509_san_dns` and `x509_hash` clients ([#267](https://github.com/impierce/openid4vc/pull/267))
- [**breaking**] sign and verify JWTs with JOSE types from IdentityKit ([#264](https://github.com/impierce/openid4vc/pull/264))

## [0.12.0](https://github.com/impierce/openid4vc/compare/oid4vp-v0.11.0...oid4vp-v0.12.0) - 2026-12-07

### Other

- *(deps)* [**breaking**] bump `identity-kit` to 0.7, `jsonwebtoken` to 12 ([#248](https://github.com/impierce/openid4vc/pull/248))

## [0.11.0](https://github.com/impierce/openid4vc/compare/oid4vp-v0.10.0...oid4vp-v0.11.0) - 2026-11-26

### Fixed

- [**breaking**] abort claims path processing (according to OID4VP 1.0 Section 7.1.1) ([#244](https://github.com/impierce/openid4vc/pull/244))

## [0.10.0](https://github.com/impierce/openid4vc/compare/oid4vp-v0.9.0...oid4vp-v0.10.0) - 2026-11-23

### Dependencies

- *(deps)* [**breaking**] update `oid4vci` to 0.9.0

## [0.9.0](https://github.com/impierce/openid4vc/compare/oid4vp-v0.8.0...oid4vp-v0.9.0) - 2026-11-19

### Dependencies

- *(deps)* [**breaking**] bump identity-kit to 0.6 ([#234](https://github.com/impierce/openid4vc/pull/234))

### Fixed

- read `client_metadata_uri` response as metadata object ([#228](https://github.com/impierce/openid4vc/pull/228))
- [**breaking**] harden default HTTP client ([#227](https://github.com/impierce/openid4vc/pull/227))

## [0.8.0](https://github.com/impierce/openid4vc/compare/oid4vp-v0.7.0...oid4vp-v0.8.0) - 2026-11-19

### Added

- [**breaking**] add `with_http_client` to `Wallet` and `Provider` ([#225](https://github.com/impierce/openid4vc/pull/225))

## [0.7.0](https://github.com/impierce/openid4vc/compare/oid4vp-v0.6.1...oid4vp-v0.7.0) - 2026-11-17

### Added

- *(oid4vp)* [**breaking**] enforce DCQL `multiple` and `trusted_authorities` ([#192](https://github.com/impierce/openid4vc/pull/192))

### Fixed

- *(oid4vp)* ignore unsupported algorithms in `client_metadata` ([#213](https://github.com/impierce/openid4vc/pull/213))

## [0.6.0](https://github.com/impierce/openid4vc/compare/oid4vp-v0.5.0...oid4vp-v0.6.0) - 2026-11-11

### Dependencies

- *(deps)* [**breaking**] bump identity-kit to 0.5 ([#205](https://github.com/impierce/openid4vc/pull/205))

## [0.5.0](https://github.com/impierce/openid4vc/compare/oid4vp-v0.4.0...oid4vp-v0.5.0) - 2026-11-06

### Other

- *(deps)* [**breaking**] let application choose `jsonwebtoken` crypto backend ([#200](https://github.com/impierce/openid4vc/pull/200))

## [0.4.0](https://github.com/impierce/openid4vc/compare/oid4vp-v0.3.0...oid4vp-v0.4.0) - 2026-11-02

### Dependencies

- *(deps)* [**breaking**] update identity-kit to 0.4.0 ([#197](https://github.com/impierce/openid4vc/pull/197))

## [0.3.0](https://github.com/impierce/openid4vc/compare/oid4vp-v0.2.0...oid4vp-v0.3.0) - 2026-10-27

### Dependencies

- *(deps)* [**breaking**] update identity-kit to 0.3.0 ([#190](https://github.com/impierce/openid4vc/pull/190))

## [0.2.0](https://github.com/impierce/openid4vc/compare/oid4vp-v0.1.0...oid4vp-v0.2.0) - 2026-10-25

### Added

- *(oid4vp)* tolerate clock skew for presentations and credential dates ([#137](https://github.com/impierce/openid4vc/pull/137))
- expose protocol schemas with `utoipa` ([#136](https://github.com/impierce/openid4vc/pull/136))
- *(tracing)* add structured tracing instrumentation across workspace ([#134](https://github.com/impierce/openid4vc/pull/134))
- implement Interactive Authorization flow ([#127](https://github.com/impierce/openid4vc/pull/127))
- check `vct_values` during DCQL evaluation ([#130](https://github.com/impierce/openid4vc/pull/130))
- add vc+sd-jwt to vp_formats_supported ([#126](https://github.com/impierce/openid4vc/pull/126))
- add `CredentialStatusVerifier` trait ([#122](https://github.com/impierce/openid4vc/pull/122))
- enhance `VpToken` validation ([#121](https://github.com/impierce/openid4vc/pull/121))
- migrate OID4VCI and OID4VP to 1.0  ([#119](https://github.com/impierce/openid4vc/pull/119))
- update OpenID4VCI to Draft 15, support Authorization Code flow ([#106](https://github.com/impierce/openid4vc/pull/106))
- update `oid4vp` to draft 28 ([#98](https://github.com/impierce/openid4vc/pull/98))
- bootstrap SD-JWT support ([#82](https://github.com/impierce/openid4vc/pull/82))
- add support for multiple signing algorithms ([#76](https://github.com/impierce/openid4vc/pull/76))
- make trait methods in `oid4vc-core` async ([#74](https://github.com/impierce/openid4vc/pull/74))
- add support for using multiple DID methods ([#70](https://github.com/impierce/openid4vc/pull/70))
- update OpenID4VCI to WG Draft 13 ([#64](https://github.com/impierce/openid4vc/pull/64))
- update SIOPv2 to WG Draft 13 ([#61](https://github.com/impierce/openid4vc/pull/61))
- update OpenID4VP to WG Draft 20 ([#62](https://github.com/impierce/openid4vc/pull/62))
- add `Clone`, `Default`, `PartialEq` implementations to several types ([#65](https://github.com/impierce/openid4vc/pull/65))
- add `Extension` trait for `SIOPv2` and `OID4VP` ([#60](https://github.com/impierce/openid4vc/pull/60))
- initial VP support ([#21](https://github.com/impierce/openid4vc/pull/21))
- add monorepo ([#29](https://github.com/impierce/openid4vc/pull/29))

### Documentation

- add `AuthorizationRequest` comments ([#129](https://github.com/impierce/openid4vc/pull/129))
- add introductory documentation for all crates ([#57](https://github.com/impierce/openid4vc/pull/57))

### Fixed

- [**breaking**] fix various parser bugs and panics ([#163](https://github.com/impierce/openid4vc/pull/163))
- validate all Credentials and nonces in Authorization Response ([#115](https://github.com/impierce/openid4vc/pull/115))
- evaluate `meta` in DCQL query, handle error gracefully ([#109](https://github.com/impierce/openid4vc/pull/109))
- deprecate async-trait for the Sign trait ([#49](https://github.com/impierce/openid4vc/pull/49))
- fix keyword

### Other

- *(oid4vp)* [**breaking**] build presentation JWTs with IdentityKit ([#174](https://github.com/impierce/openid4vc/pull/174))
- *(oid4vp)* [**breaking**] validate VP tokens with IdentityKit ([#173](https://github.com/impierce/openid4vc/pull/173))
- [**breaking**] replace `derivative`, `paste` and `lazy_static` ([#171](https://github.com/impierce/openid4vc/pull/171))
- *(deps)* [**breaking**] update all dependencies to latest versions ([#164](https://github.com/impierce/openid4vc/pull/164))
- make credential format validators inside `vp_token_validator` public ([#133](https://github.com/impierce/openid4vc/pull/133))
- bump `identity_credential` to `v1.6.0-beta.7` ([#110](https://github.com/impierce/openid4vc/pull/110))
- support multiple did's and oid4vc-manager ([#28](https://github.com/impierce/openid4vc/pull/28))
