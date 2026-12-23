# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.12.0](https://github.com/impierce/openid4vc/compare/oid4vci-v0.11.0...oid4vci-v0.12.0) - 2026-12-23

### Added

- *(siopv2)* [**breaking**] verify Request Objects of `x509_san_dns` and `x509_hash` clients ([#267](https://github.com/impierce/openid4vc/pull/267))
- [**breaking**] sign and verify JWTs with ML-DSA `AKP` key in `jwk` header ([#265](https://github.com/impierce/openid4vc/pull/265))
- [**breaking**] sign and verify JWTs with JOSE types from IdentityKit ([#264](https://github.com/impierce/openid4vc/pull/264))

## [0.11.0](https://github.com/impierce/openid4vc/compare/oid4vci-v0.10.0...oid4vci-v0.11.0) - 2026-12-07

### Fixed

- *(oid4vci)* send `credential_identifier` returned in Token Response ([#252](https://github.com/impierce/openid4vc/pull/252))

### Other

- *(deps)* [**breaking**] bump `identity-kit` to 0.7, `jsonwebtoken` to 12 ([#248](https://github.com/impierce/openid4vc/pull/248))

## [0.10.0](https://github.com/impierce/openid4vc/compare/oid4vci-v0.9.0...oid4vci-v0.10.0) - 2026-11-26

### Added

- *(oid4vc-core)* check the shape of claims path pointers (OID4VCI Appendix C) ([#241](https://github.com/impierce/openid4vc/pull/241))

### Fixed

- *(oid4vci)* [**breaking**] keep authorization details `locations` as provided ([#245](https://github.com/impierce/openid4vc/pull/245))

## [0.9.0](https://github.com/impierce/openid4vc/compare/oid4vci-v0.8.0...oid4vci-v0.9.0) - 2026-11-23

### Added

- [**breaking**] keep extra claim display parameters, check OID4VCI Appendix B.3 ([#236](https://github.com/impierce/openid4vc/pull/236))

## [0.8.0](https://github.com/impierce/openid4vc/compare/oid4vci-v0.7.0...oid4vci-v0.8.0) - 2026-11-19

### Added

- *(oid4vci)* send `jwk` key proofs to issuers binding to JWK ([#221](https://github.com/impierce/openid4vc/pull/221))

### Fixed

- [**breaking**] harden default HTTP client ([#227](https://github.com/impierce/openid4vc/pull/227))
- *(oid4vci)* [**breaking**] keep Credential Issuer Identifier as received ([#233](https://github.com/impierce/openid4vc/pull/233))

## [0.7.0](https://github.com/impierce/openid4vc/compare/oid4vci-v0.6.1...oid4vci-v0.7.0) - 2026-11-19

### Added

- [**breaking**] add `with_http_client` to `Wallet` and `Provider` ([#225](https://github.com/impierce/openid4vc/pull/225))

### Fixed

- *(oid4vci)* send `Content-Length` with nonce request ([#220](https://github.com/impierce/openid4vc/pull/220))

## [0.6.1](https://github.com/impierce/openid4vc/compare/oid4vci-v0.6.0...oid4vci-v0.6.1) - 2026-11-12

### Fixed

- remove personal data and secrets from logs ([#208](https://github.com/impierce/openid4vc/pull/208))

## [0.6.0](https://github.com/impierce/openid4vc/compare/oid4vci-v0.5.0...oid4vci-v0.6.0) - 2026-11-11

### Dependencies

- *(deps)* [**breaking**] bump identity-kit to 0.5 ([#205](https://github.com/impierce/openid4vc/pull/205))

## [0.5.0](https://github.com/impierce/openid4vc/compare/oid4vci-v0.4.0...oid4vci-v0.5.0) - 2026-11-06

### Other

- *(deps)* [**breaking**] let application choose `jsonwebtoken` crypto backend ([#200](https://github.com/impierce/openid4vc/pull/200))

## [0.4.0](https://github.com/impierce/openid4vc/compare/oid4vci-v0.3.0...oid4vci-v0.4.0) - 2026-11-02

### Dependencies

- *(deps)* [**breaking**] update `oid4vc-core` to 0.4.0, which uses identity-kit 0.4.0 ([#197](https://github.com/impierce/openid4vc/pull/197))

## [0.3.0](https://github.com/impierce/openid4vc/compare/oid4vci-v0.2.0...oid4vci-v0.3.0) - 2026-10-27

### Dependencies

- *(deps)* [**breaking**] update `oid4vc-core` to 0.3.0, which uses identity-kit 0.3.0 ([#190](https://github.com/impierce/openid4vc/pull/190))

## [0.2.0](https://github.com/impierce/openid4vc/compare/oid4vci-v0.1.0...oid4vci-v0.2.0) - 2026-10-25

### Added

- expose protocol schemas with `utoipa` ([#136](https://github.com/impierce/openid4vc/pull/136))
- *(tracing)* add structured tracing instrumentation across workspace ([#134](https://github.com/impierce/openid4vc/pull/134))
- introduce `utoipa` feature, document `TxCodeConstraints` schema ([#132](https://github.com/impierce/openid4vc/pull/132))
- implement Interactive Authorization flow ([#127](https://github.com/impierce/openid4vc/pull/127))
- update Credential Format extension point for `vc+sd-jwt` ([#118](https://github.com/impierce/openid4vc/pull/118))
- migrate OID4VCI and OID4VP to 1.0  ([#119](https://github.com/impierce/openid4vc/pull/119))
- update OpenID4VCI to Draft 15, support Authorization Code flow ([#106](https://github.com/impierce/openid4vc/pull/106))
- add TxCode to Credential Offer parameters ([#107](https://github.com/impierce/openid4vc/pull/107))
- update `oid4vp` to draft 28 ([#98](https://github.com/impierce/openid4vc/pull/98))
- feat : implement Display and Error traits for OID4VCI error types ([#92](https://github.com/impierce/openid4vc/pull/92))
- require `Debug` supertrait for `ExternalSign` and `Subject` ([#97](https://github.com/impierce/openid4vc/pull/97))
- implement error responses ([#90](https://github.com/impierce/openid4vc/pull/90))
- add `NotificationRequest` struct
- bootstrap SD-JWT support ([#82](https://github.com/impierce/openid4vc/pull/82))
- derive `Clone` trait for `TokenRequest` ([#79](https://github.com/impierce/openid4vc/pull/79))
- add support for multiple signing algorithms ([#76](https://github.com/impierce/openid4vc/pull/76))
- make trait methods in `oid4vc-core` async ([#74](https://github.com/impierce/openid4vc/pull/74))
- add support for using multiple DID methods ([#70](https://github.com/impierce/openid4vc/pull/70))
- update OpenID4VCI to WG Draft 13 ([#64](https://github.com/impierce/openid4vc/pull/64))
- update SIOPv2 to WG Draft 13 ([#61](https://github.com/impierce/openid4vc/pull/61))
- add `Clone`, `Default`, `PartialEq` implementations to several types ([#65](https://github.com/impierce/openid4vc/pull/65))
- add `Extension` trait for `SIOPv2` and `OID4VP` ([#60](https://github.com/impierce/openid4vc/pull/60))
- ExternalSign, optional endpoints, VpToken ([#55](https://github.com/impierce/openid4vc/pull/55))
- add credential_offer_uri ([#52](https://github.com/impierce/openid4vc/pull/52))
- add Batch Credential Endpoint ([#51](https://github.com/impierce/openid4vc/pull/51))
- add pre-authorized code flow ([#44](https://github.com/impierce/openid4vc/pull/44))
- initial VP support ([#21](https://github.com/impierce/openid4vc/pull/21))
- add monorepo ([#29](https://github.com/impierce/openid4vc/pull/29))

### Documentation

- add `AuthorizationRequest` comments ([#129](https://github.com/impierce/openid4vc/pull/129))
- Update OID4VC Checklist for readability ([#94](https://github.com/impierce/openid4vc/pull/94))
- add implementation checklist for OpenID4VCI specifications ([#89](https://github.com/impierce/openid4vc/pull/89))
- add introductory documentation for all crates ([#57](https://github.com/impierce/openid4vc/pull/57))

### Fixed

- [**breaking**] fix various parser bugs and panics ([#163](https://github.com/impierce/openid4vc/pull/163))
- make `authorization_details` optional in (Pushed) Authorization Request ([#128](https://github.com/impierce/openid4vc/pull/128))
- validate all Credentials and nonces in Authorization Response ([#115](https://github.com/impierce/openid4vc/pull/115))
- improve deserialization robustness and simplify generics ([#114](https://github.com/impierce/openid4vc/pull/114))
- update OAuth Authorization Server Metadata endpoint construction ([#113](https://github.com/impierce/openid4vc/pull/113))
- change proof signing algorithms type from `Algorithm` to `String` ([#112](https://github.com/impierce/openid4vc/pull/112))
- evaluate `meta` in DCQL query, handle error gracefully ([#109](https://github.com/impierce/openid4vc/pull/109))
- remove extra quotation marks from credential offer URIs ([#100](https://github.com/impierce/openid4vc/pull/100))
- pop trailing slash when requesting Issuer metadata ([#91](https://github.com/impierce/openid4vc/pull/91))
- make `proof_types_supported` requirement optional ([#84](https://github.com/impierce/openid4vc/pull/84))
- fix keyword

### Other

- [**breaking**] replace `derivative`, `paste` and `lazy_static` ([#171](https://github.com/impierce/openid4vc/pull/171))
- *(deps)* [**breaking**] update all dependencies to latest versions ([#164](https://github.com/impierce/openid4vc/pull/164))
- pin identity dependencies to v1.6.0-beta.2 ([#103](https://github.com/impierce/openid4vc/pull/103))
- support multiple did's and oid4vc-manager ([#28](https://github.com/impierce/openid4vc/pull/28))
