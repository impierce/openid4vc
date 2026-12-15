# Rust library for OpenID for Verifiable Credentials

[![codecov](https://codecov.io/github/impierce/openid4vc/graph/badge.svg?token=CDL92C53JL)](https://codecov.io/github/impierce/openid4vc)
[![QA](https://github.com/impierce/openid4vc/actions/workflows/qa.yml/badge.svg)](https://github.com/impierce/openid4vc/actions/workflows/qa.yml)
[![Audit](https://github.com/impierce/openid4vc/actions/workflows/audit.yml/badge.svg)](https://github.com/impierce/openid4vc/actions/workflows/audit.yml)
[![Rust: 100%](https://img.shields.io/badge/Rust-100%25-CE422B?logo=rust&logoColor=white)](https://www.rust-lang.org)

This is a library for the OpenID for Verifiable Credentials (OpenID4VC) specifications family developed by the [OpenID
Digital Credentials Protocols
Working Group](https://openid.net/wg/digital-credentials-protocols/).

The Digital Credentials Protocols (DCP) Working Group focuses on creating OpenID specifications for a model where
issuers provide digital credentials to holders, allowing holders to present them to verifiers. These digital
credentials contain cryptographically signed statements about the holder, and verifiers can check their authenticity.
The primary goals include enhancing user control and privacy over identity information, making identity verification
more efficient and secure, and establishing a universal approach for identification, authentication, and authorization
in both digital and physical spaces.

An overview of all the specifications developed by the OpenID Digital Credentials Protocols Working Group can be found [here](https://openid.net/wg/digital-credentials-protocols/specifications/).

This workspace includes Rust implementations for the following DCP specifications:
| Specification | Description | Version
| -------------------| ------------------------------------------ | -------
| [OID4VCI](oid4vci) | OpenID for Verifiable Credential Issuance 1.0 | [OID4VCI 1.0 published: 16 September 2025](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#)
| [OID4VP](oid4vp) | OpenID for Verifiable Presentations | [OID4VP 1.0 published 9 July 2025](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html)
| [SIOPv2](siopv2) | Self-Issued OpenID Provider v2 | [Working Group Draft 13 published: 28 November 2023](https://openid.net/specs/openid-connect-self-issued-v2-1_0-13.html)

### OID4VC Manager

For an easy-to-use library that combines all the above specifications, please check out:

- [OID4VC-Manager](oid4vc-manager)

### JWT signature algorithms

The crates sign and verify JWTs with the JOSE types of [`identity-kit`](https://crates.io/crates/identity-kit): `EdDSA`, `ES256`, `ES256K` and ML-DSA-44, ML-DSA-65 and ML-DSA-87 ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)) are verified out of the box.
To verify `RS256` and `PS256`, for example a Request Object of a verifier with an RSA key, enable identity-kit's `rsa` feature in the application:

```toml
identity-kit = { version = "0.7", features = ["rsa"] }
```

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to set up, test and submit changes.
The architecture is described in [`docs/DESIGN.md`](docs/DESIGN.md), the feature checklist per specification is [`docs/FEATURES.md`](docs/FEATURES.md), and design decisions are recorded in [`docs/adr/`](docs/adr/).
Coding agents start from [`AGENTS.md`](AGENTS.md).
To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Release

Releases are automated with [release-plz](https://release-plz.dev/): on every push to `main` it checks which crates changed since their last release and, if any did, opens or updates a release pull request with their next versions and changelogs, derived from the [Conventional Commits](https://www.conventionalcommits.org/) since that release; merging it publishes those crates to crates.io with a tag and GitHub release each.
[`docs/RELEASE.md`](docs/RELEASE.md) describes the process and the credential setup.
