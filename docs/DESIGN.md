# openid4vc: Design

`openid4vc` is a Cargo workspace of Rust libraries for the OpenID for Verifiable Credentials
(OpenID4VC) specification family of the
[OpenID Digital Credentials Protocols Working Group](https://openid.net/wg/digital-credentials-protocols/):
credential issuance (OID4VCI), presentation (OID4VP) and self-issued identity (SIOPv2). It is
published as **five crates** plus an unpublished facade. The main consumer is
[`impierce/ssi-agent`](https://github.com/impierce/ssi-agent) (UniCore).

This document describes the architecture as it is, so that changes can be judged against it. Where
the code falls short of the principles, the gap is named in [Known gaps](#known-gaps) rather than
papered over. Deviations from this document are recorded as ADRs in [`adr/`](adr/).

## Principles

1. **Wire types mirror the specification.** Every request, response and metadata document is a
   `serde` struct or enum whose field names, optionality and defaults follow the specification's
   JSON, with the spec section cited in the doc comment. Specification examples are the test
   oracle (`*/tests/examples/*.json`, inline vectors); no fixture of another implementation's
   output is ever committed.
2. **One request machinery, protocol-specific payloads.** `oid4vc-core` defines the generic
   OAuth-shaped `AuthorizationRequest` and `AuthorizationResponse`. SIOPv2 and OID4VP each plug
   their parameters and token logic in through the `Extension` trait, so parsing, signing (JAR) and
   sending a request is written once.
3. **Cryptography and identity behind traits.** Who signs (`Subject`, `Sign`, `ExternalSign`), how
   a key is found (`Verify`, identity-kit's `KeyResolver`), whether a credential is revoked
   (identity-kit's `StatusCheck`) and where an issuer keeps state (`Storage`) are traits. The
   library ships a `did:key` subject for development; vendor and method specific implementations
   live in consumers.
4. **Protocol logic free of I/O where it can be.** HTTP is confined to the `reqwest` clients
   (`oid4vci::Wallet`, `siopv2::Provider`, the client-metadata fetch in the extensions) and to
   `oid4vc-manager`'s `axum` issuer server. Parsing, validation and evaluation are pure functions
   over the wire types, which keeps them unit-testable and fuzzable.
5. **Additive features.** `utoipa` adds OpenAPI schemas to the wire types; `test-utils` adds test
   subjects. Everything builds with any combination.
6. **Specification versions are tracked explicitly.** The crate READMEs and
   [`FEATURES.md`](FEATURES.md) name the version each crate implements: OID4VCI 1.0 (final, 16
   September 2025), OID4VP 1.0 (final, 9 July 2025), SIOPv2 working group draft 13 (28 November
   2023), plus the OID4VCI Interactive Authorization draft.
7. **Publishable.** No git or path dependencies outside the workspace, versions and changelogs
   derived from Conventional Commits, `cargo publish --dry-run` green on every pull request. All
   but the versions and changelogs hold; those come with the release pipeline
   ([`PLAN.md`](PLAN.md), Phase C).

## Layout

```
openid4vc/
├── Cargo.toml                 # workspace + the `oid4vc` facade package (ADR 0002)
├── oid4vc-core/               # shared traits, request/response machinery, utilities
│   └── src/
│       ├── authentication/    # Sign, Verify, Subject, ExternalSign, Validator
│       ├── authorization_request.rs, authorization_response.rs
│       ├── openid4vc_extension.rs   # Extension, RequestHandle, ResponseHandle, OpenID4VC, Generic
│       ├── client_metadata.rs, scope.rs, subject_syntax_type.rs, rfc7519_claims.rs
│       ├── claim_path_pointer.rs    # JSON claim path pointer shared by OID4VCI and DCQL
│       ├── jwt.rs, utils/           # JWT encode/decode, form-urlencoded, DID kid normalisation
│       └── test_utils.rs            # [test-utils]
├── oid4vci/                   # OID4VCI 1.0 wire types, CredentialIssuer, Wallet client
│   └── src/
│       ├── credential_offer.rs, authorization_request.rs, authorization_details.rs, token_*.rs,
│       │   credential_request.rs, credential_response.rs, proof.rs, proofs.rs, nonce_response.rs,
│       │   notification_request.rs, interactive_authorization_*.rs, errors.rs
│       ├── credential_issuer/       # CredentialIssuer, issuer and authorization server metadata
│       ├── credential_format_profiles/   # jwt_vc_json, jwt_vc_json-ld, ldp_vc, mso_mdoc, dc+sd-jwt, vc+sd-jwt
│       └── wallet/                  # Wallet: the HTTP client side of every OID4VCI endpoint
├── oid4vp/                    # OID4VP 1.0: request parameters, DCQL, VP token
│   └── src/
│       ├── oid4vp.rs                # the OID4VP Extension
│       ├── authorization_request.rs # parameters, ClientId prefixes, verifier metadata
│       ├── dcql/, dcql_evaluation.rs
│       └── token/                   # VpToken, builders, VpTokenValidator
├── siopv2/                    # SIOPv2 draft 13: ID token, Provider, RelyingParty
├── oid4vc-manager/            # ProviderManager, RelyingPartyManager, CredentialIssuerManager, axum server
│   └── tests/                 # end-to-end flows: pre-authorized code, authorization code, SIOPv2, OID4VP
└── src/lib.rs                 # the facade: re-exports the five crates
```

Dependency order, which is also the publishing order:

```
oid4vc-core ──► oid4vci ──► oid4vp ──┐
      │                              ├──► oid4vc-manager ──► oid4vc (facade)
      └──────► siopv2 ───────────────┘
```

## `oid4vc-core`

### Authentication traits

```rust
pub trait Sign: Send + Sync {
    async fn key_id(&self, subject_syntax_type: &str, algorithm: JwsAlgorithm) -> Option<String>;
    async fn sign(&self, message: &str, subject_syntax_type: &str, algorithm: JwsAlgorithm) -> Result<Vec<u8>>;
    fn external_signer(&self) -> Option<Arc<dyn ExternalSign>>;
}
pub trait Verify: Send + Sync {
    async fn public_key(&self, kid: &str) -> Result<Jwk>;
    fn jws_verifier(&self) -> &dyn JwsVerifier { &DefaultVerifier }
}
pub trait Subject: Sign + Verify + Send + Sync + Debug {
    async fn identifier(&self, subject_syntax_type: &str, algorithm: JwsAlgorithm) -> Result<String>;
}
pub type SigningSubject = Arc<dyn Subject>;
```

A `Subject` is a party that can identify itself (a DID or a JWK thumbprint, chosen by the
`SubjectSyntaxType` string), sign for that identifier and look up public keys by `kid`. `Sign`
asks for a *subject syntax type* and an *algorithm* on every call because one subject may hold
several keys (issue #76 added multi-algorithm support). `ExternalSign` lets a remote signer (HSM,
KMS, mobile secure element) perform the raw signature. `Validator` is an enum over `Arc<dyn
Subject>` or `Arc<dyn Verify>` with one job: `decode::<T>(jwt, accepted_algorithms)`, which reads
`kid` and `alg` from the header, refuses an algorithm the caller does not accept, resolves the key
and verifies.

Algorithms, headers and keys are identity-kit's `jose::{JwsAlgorithm, JwsHeader, Jwk}`
([ADR 0003](adr/0003-identity-kit-jose.md)), so a subject can sign with any algorithm identity-kit
names, ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9964) included. `Verify::public_key` returns the key
as a `Jwk`, which carries its type, and `Verify::jws_verifier` names what checks the signature:
`DefaultVerifier` unless an implementation overrides it. A type that wraps another `Verify`
forwards `jws_verifier`, or it verifies with `DefaultVerifier` whatever the wrapped type uses.

`SubjectSyntaxType` is either `JwkThumbprint` (`urn:ietf:params:oauth:jwk-thumbprint`) or
`Did(DidMethod)`, where `DidMethod` carries an optional namespace (`did:iota:smr`, issue #75).

### The `Extension` mechanism

```rust
pub trait RequestHandle  { type Parameters; type Builder: Default; }
pub trait ResponseHandle { type Input; type Parameters; type ResponseItem; }

pub trait Extension: Serialize + ... {
    type RequestHandle: RequestHandle;
    type ResponseHandle: ResponseHandle;
    async fn generate_token(subject, client_id, request_parameters, user_input, syntax_type, alg) -> Result<Vec<String>>;
    async fn get_relying_party_supported_algorithms(request_parameters) -> Result<Vec<JwsAlgorithm>>;
    async fn get_relying_party_supported_syntax_types(request_parameters) -> Result<Vec<SubjectSyntaxType>>;
    fn build_authorization_response(jwts, user_input, redirect_uri, state) -> Result<AuthorizationResponse<Self>>;
    async fn protect_authorization_response(client, request_parameters, response) -> Result<AuthorizationResponse<Self>>;
    async fn decode_authorization_response(validator, response, accepted_algorithms) -> Result<ResponseItem>;
}
pub trait OpenID4VC {}          // marker: an Extension that is a real protocol (SIOPv2, OID4VP)
pub struct Generic;              // Extension whose parameters are `serde_json::Value`
```

`AuthorizationRequest<B: Body>` is generic over how the request travels:

- `Object<E: Extension>`: the request object itself, `RFC7519Claims` + `client_id` +
  `redirect_uri`/`response_uri` + `state` + `E`'s parameters, all `#[serde(flatten)]`ed into one
  JSON object that is also what gets signed as a JAR request JWT.
- `ByValue { client_id, request }`: the `request=` JWT form.
- `ByReference { client_id, request_uri }`: the `request_uri=` form.

A request is first parsed as `AuthorizationRequest<Object<Generic>>` (any parameters), then
narrowed with `AuthorizationRequest::<Object<E>>::from_generic` once the protocol is known. Each
extension provides its own `Builder` type. `AuthorizationResponse<E>` carries `redirect_uri`,
`state` and `E`'s response parameters the same way. `ClientMetadataResource<T>` is the
by-value-or-by-URI client metadata, with `T` the protocol's metadata parameters and `other`
collecting unknown fields.

### Shared vocabulary

`Scope`/`ScopeValue` (OpenID Connect scopes), `RFC7519Claims` (`iss`, `sub`, `aud`, `exp`, `nbf`,
`iat`, `jti`), `ClaimPathPointer` (the JSON claims path of OID4VCI and DCQL, with
`get_values_from_json`, which follows the processing rules of OID4VP 1.0, Section 7.1.1: a key or index
that is not there drops the element, a component that does not fit the data or an empty selection is a
`ClaimPathProcessingError`), `StringOrObject`, `JsonObject`, the `builder_fn!` macro for builder
setters, `jwt::{encode, decode, extract_header}` over identity-kit's JOSE types, and form-urlencoded
helpers that serialize nested objects as JSON strings the way the specs expect.

`oid4vc_core::jwt` signs and verifies every JWT that is not a credential or a presentation: Request
Objects, ID Tokens and key proofs. `decode` verifies with a key the caller resolved, `decode_with_jwk`
with the key in the `jwk` header (`EdDSA`, `ES256` and ML-DSA, whose key is an `AKP` key of the
header's algorithm, [ADR 0004](adr/0004-akp-keys-by-value.md)), `decode_with_jwks` with the key of a
JWK Set (`JwkSet`) that fits the header. All three take the algorithms the caller accepts and the
`JwsVerifier` to verify with, and check in this order:

1. The header reads: an `alg` that is a string, no member name twice, members of the right JSON type.
2. The algorithm is one the caller accepts. There is no default: the relying party passes the
   algorithms it asked for, the provider those it takes Request Objects in, the credential issuer
   those it takes key proofs in. Shared-secret algorithms (`HS256`, `HS384`, `HS512`) and names that
   are no algorithm are refused here. `decode_with_jwk` also refuses every algorithm but those of
   `jwt::JWK_ALGORITHMS` (`EdDSA`, `ES256`, ML-DSA-44, ML-DSA-65, ML-DSA-87).
3. The key fits. Its type and curve are the algorithm's, and an `AKP` key names the algorithm. What
   else is checked depends on where the key comes from:
   - `decode`: the `use`, `key_ops` and `alg` of the key allow verifying with it.
   - `decode_with_jwk`: the header has a `jwk` and no `kid`, and the `jwk` is a public key, without
     a private member.
   - `decode_with_jwks`: exactly one key of the set fits. A key fits when the header names no `kid`
     or its `kid`, its `use`, `key_ops` and `alg` allow verifying with it, and its members hold a
     public key of its type. No signature is verified to choose between keys.
4. The header has no `crit`.
5. The JWT reads as identity-kit's `CompactJws`: payload and signature are base64url, a `b64` member
   is `true` (any other value, `null` included, is refused), and a `jwk` member that is not `null`
   is a JWK, also where the JWT is not verified with it.
6. The verifier accepts the signature.
7. The payload is a JSON object without a member name twice, and reads as the claims type.

Steps 1 to 4 and 7 are code of `oid4vc_core::jwt` and step 5 is identity-kit's, so all of them hold
whatever `JwsVerifier` an application brings. Registered claims (`exp`, `nbf`, `aud`) are the
caller's to check. `Validator::decode` does steps 1 and 2 itself, asks for the key its `kid` names
and passes it to `decode`: no key is looked up for an algorithm that is not accepted.

`decode_header` and `extract_header` only do step 1: they read `kid`, `typ` and the name of the
algorithm of any JWT, also of one the library does not verify. Metadata keeps algorithm names the
same way: `AlgorithmName` (`id_token_signed_response_alg`) and `AlgValues` hold what an entity
wrote, and `algorithm()` and `algorithms()` give the ones the library knows.

`DefaultVerifier` always verifies EdDSA, ES256 and ML-DSA; the Cargo features `secp256k1` (on by
default) and `rsa` (off by default) add ES256K, and RS256 and PS256. Every crate has both under the
same name and passes them on to the crates it builds on.

### Verification

Credentials and presentations are verified with identity-kit's three extension points: a
`resolver::KeyResolver` turns the key reference of a JWT into a public key (identity-kit's
`Resolver` with the DID methods a verifier accepts, `CompositeKeyResolver` to add keys by value or
the key sets of HTTPS issuers), a `jose::JwsVerifier` checks the signature (`DefaultVerifier`:
EdDSA, ES256, ES256K with low `s` only (feature `secp256k1`), RS256 and PS256 (feature `rsa`), and
ML-DSA-44, ML-DSA-65 and ML-DSA-87), and a `vc::validation::StatusCheck` checks the
`credentialStatus` entries and `status` claims (`StatusListCheck` for the Token Status List).
`oid4vp`'s validator is generic over all three, so it is independent of any DID method or status
list implementation.

## `oid4vci`

Everything in OID4VCI 1.0 as data, plus the wallet side as a client. There is no issuer server in
this crate; `CredentialIssuer` holds the issuer's `Subject`, `CredentialIssuerMetadata` and
`AuthorizationServerMetadata` and validates proofs of possession: `validate_proofs` by the key
their `kid` names; `validate_proofs_for_configuration` also by the `jwk` in their header (an
Ed25519, a P-256 or an ML-DSA key), when the Credential Configuration asked for binds to `jwk`. It
also requires the `typ`, the `iat`, an `aud` that names this issuer and, when that configuration
lists algorithms for `jwt` proofs, one of those, and returns the key each proof was verified with.
The server is in `oid4vc-manager`.

- **Credential Offer**: `CredentialOffer` (by value or `credential_offer_uri`), rendered to and
  parsed from the `openid-credential-offer://` URL; `Grants` with `authorization_code`
  (`issuer_state`, `authorization_server`) and `pre-authorized_code` (`tx_code` constraints with
  input mode, length and description; `interval`).
- **Authorization**: `AuthorizationRequest` (response type, `authorization_details`, scope,
  `issuer_state`, PKCE) and `AuthorizationDetailsObject` (`openid_credential` with
  `credential_configuration_id`, `claims` as path pointers, `locations`,
  `credential_identifiers`). `Wallet` supports pushed authorization requests.
- **Interactive Authorization** (draft): `InteractiveAuthorizationRequest`, follow-up request and
  the response states (`redirect_to_web`, `require_presentation`, `authorization_code`, error).
- **Token**: `TokenRequest` tagged by `grant_type` (authorization code with PKCE verifier,
  pre-authorized code with `tx_code`), `TokenResponse` with `authorization_details`.
- **Nonce endpoint**: `NonceResponse`.
- **Credential**: `CredentialRequest` by `credential_identifier` or
  `credential_configuration_id`, `Proofs` (a batch of `jwt` proofs), `CredentialResponse` as
  immediate `credentials[]` + `notification_id` or deferred `transaction_id` + `interval`.
- **Notification**: `NotificationRequest` with the three events.
- **Metadata**: `CredentialIssuerMetadata` (`/.well-known/openid-credential-issuer`, including
  `credential_configurations_supported`, display, batch issuance, response encryption, signed
  metadata) and `AuthorizationServerMetadata` (`/.well-known/oauth-authorization-server`, with the
  PAR and interactive authorization extensions).
- **Claims descriptions**: a claim's display objects (`ClaimDescriptionDisplay`) have `name` and
  `locale`, both optional (Appendix B.2), and keep every other parameter in
  `additional_parameters`, which is serialized next to them. The crates do not interpret those
  parameters; that is left to the application. `CredentialConfigurationsSupportedObject::check_claims_descriptions`
  checks the claims of one configuration against Appendix B.3 (no claim described twice, no
  contradicting descriptions) with `oid4vc_core::claim_path_pointer::check_claims_description_paths`;
  for `mso_mdoc` a non-negative integer in a path may be a map key (Appendix C.2). Each path must
  also be able to address a claim (`ClaimPathPointer::check_shape`): for `mso_mdoc` it starts with
  two strings, the namespace and the data element identifier (Appendix C.2); for the JSON-based
  formats with a string, a key of the top-level object (Appendix C.1.1). For a format the crates do
  not know, B.3 is applied as it reads and nothing is assumed about where a path starts. Nothing in the
  crates calls it: issuers run it before publishing, Wallets before using `claims`. Its time grows
  with the total length of the paths, so it can run on metadata from any Credential Issuer.
- **Credential format profiles**: a macro generates, per format, a marker type, a `Parameters`
  type (what issuer metadata and authorization details carry) and a `Credential` type (the issued
  credential); `CredentialFormats<C>` is the enum over `jwt_vc_json`, `jwt_vc_json-ld`, `ldp_vc`,
  `mso_mdoc`, `dc+sd-jwt` and the legacy `vc+sd-jwt`.
- **Errors**: `OID4VCError<T>` wraps the per-endpoint error enums (authorization, token,
  credential, deferred credential, notification, interactive authorization) with `ErrorStatusCode`
  giving each its HTTP status.
- **`Wallet`**: a `reqwest` client with retry middleware covering every endpoint above: fetch the
  offer, discover both metadata documents, PAR, authorize, token, nonce, credential (selecting the
  proof algorithm and subject syntax type the issuer supports, and naming the key by `jwk` for an
  issuer that binds to a key (`jwk`, `cose_key`) and to none of the Wallet's syntax types, with an algorithm whose key
  has a JWK form here: EdDSA, ES256 and ML-DSA), interactive authorization
  and follow-up, notification.
- **`utoipa`**: `ToSchema` on the wire types, tested against the generated OpenAPI document in
  `oid4vci/tests/openapi_schemas.rs`.

## `oid4vp`

OID4VP 1.0 with DCQL. Presentation Exchange is gone, as in the specification.

- **`OID4VP` extension**: `AuthorizationRequestParameters` with `response_type: vp_token`
  (enforced by `monostate::MustBe!`), `dcql_query`, `response_mode`, `nonce`, `scope`,
  `client_metadata`, `transaction_data`, `verifier_info`, `request_uri_method`. The extension
  reads the verifier's supported algorithms and subject syntax types from the client metadata
  (fetching it when given by URI) and builds the response from a `VpToken`.
- **Client identifier**: `ClientId` parses and prints the 1.0 prefixes (none for a pre-registered
  client, `redirect_uri`, `openid_federation`, `decentralized_identifier`, `verifier_attestation`,
  `x509_san_dns`, `x509_hash`).
- **Verifier metadata**: `ClientMetadataParameters` with `vp_formats_supported` per format
  (`jwt_vc_json`, `jwt_vp_json`, `dc+sd-jwt`, `vc+sd-jwt`, `ldp_vc`, `di_vp`, `mso_mdoc`),
  `jwks` and `encrypted_response_enc_values_supported`.
- **Encrypted responses** (`encryption.rs`): for the response mode `direct_post.jwt`, the extension
  encrypts the response in `protect_authorization_response`, with identity-kit's `CompactJwe`:
  `ECDH-ES` to the first P-256 key of the verifier's `jwks` that has that `alg`, and `A256GCM` when
  the verifier lists it, `A128GCM` otherwise. `AuthorizationResponseParameters` is then the
  `Encrypted` variant, which serializes to the `response` parameter alone, so a caller that posts the
  response itself sends it encrypted too. There is no fallback: a request the wallet cannot encrypt
  for, or whose response mode is another that ends in `.jwt`, gives a `ResponseEncryptionError` and
  no response. A verifier decrypts with `EncryptedResponse::decrypt` and an `EcdhKey`, or a
  `JweDecrypter` of its own, which it finds by the `kid` of the JWE: `state` is encrypted. Keeping
  the key between request and response is the verifier's.
- **DCQL** (`dcql/`): `DcqlQuery` → `CredentialQuery` (`id`, `format`, `multiple`, `meta`,
  `trusted_authorities`, `require_cryptographic_holder_binding`, `claims`, `claim_sets`) and
  `CredentialSetQuery`. `meta` is an untagged enum over the W3C (`type_values`), SD-JWT VC
  (`vct_values`) and mdoc (`doctype_value`) shapes, validated against the format. `validate_all`
  enforces the specification's structural rules (unique ids, claim ids required when claim sets
  exist, set options referencing known queries). `dcql_evaluation` decides whether a decoded VP
  token satisfies a query: credential sets, per-query `meta` and claims, value matching. A claim
  that is not in a presentation leaves its claims query unsatisfied, so claim sets and credential
  sets fall back to their next option. A claims query whose path does not fit a presentation is a
  `DcqlEvaluationError`; every claims query is evaluated, so whether there is an error does not depend on order.
- **VP token** (`token/`): `VpToken` is the map from credential query id to presentations
  (`StringOrObject`). `VpTokenBuilder` checks a submission against the query before building
  (required sets, unrequested ids). `VerifiablePresentationJwt` and its builder wrap a W3C
  presentation in the claims of a JWT: a VCDM 1.1 `identity_kit::vc::Presentation` of credential
  JWTs (`jwt_vc_json`) in the `vp` claim, or a VCDM 2.0 `PresentationV2` of enveloped credentials
  (`vc+sd-jwt`) as the payload itself, with `iss` the holder, `aud` and `nonce`. `VpTokenValidator<R, V>` takes identity-kit's `KeyResolver`, a
  `JwsVerifier` (`DefaultVerifier` unless given) and a `StatusCheck`, and validates `jwt_vc_json`,
  `dc+sd-jwt` and `vc+sd-jwt` presentations with identity-kit's `JwtPresentationValidator` and
  `SdJwtCredentialValidator`: presentation signature, `aud`/`nonce` (the SD-JWT key binding JWT's
  signature, `aud`, `nonce` and `sd_hash`), credential signatures, that every credential subject is
  the holder, validity dates with a configurable clock skew leeway (default 60 s), credential status
  (per a `StatusPolicy`, `SkipUnsupported` by default), and DCQL evaluation of the decoded result.
  A `vc+sd-jwt` presentation JWT may carry `typ: JWT` instead of `vp+jwt`, as `jwt::encode` signs
  it and as presentations built with `identity_credential` did.
- **mdoc** (`mdoc.rs`, ADR 0006): identity-kit has the format, this crate what binds a presentation to
  an OpenID4VP request. `ResponseTarget` is the `response_uri` or `redirect_uri` and, for an encrypted
  response, the verifier's key; with `client_id` and `nonce` it gives the `SessionTranscript` that the
  wallet signs with identity-kit's `Document::sign`. `VpTokenValidator::validate_vp_token_sent_to`
  takes the target and validates `mso_mdoc` presentations with identity-kit's `MdocValidator`, with
  the document type of the query. The `KeyResolver` has to accept the certificate chain of the issuer.
  An mdoc decodes to its issuer-signed data elements, by namespace and identifier. `validate_vp_token`
  refuses an mdoc with holder binding.

## `siopv2`

SIOPv2 draft 13: the wallet acts as an OpenID Provider and issues ID tokens about itself.

- **`SIOPv2` extension**: `AuthorizationRequestParameters` with `response_type: id_token`,
  `scope`, `nonce`, `claims` (typed `ClaimRequests` for the standard OpenID Connect claims) and
  `client_metadata` with `subject_syntax_types_supported` and `id_token_signed_response_alg`.
  `generate_token` builds and signs the ID token (`iss == sub`, `aud` = client id, `nonce`, 10 min
  expiry, requested standard claims).
- **`IdToken`** and `IdTokenBuilder`; `StandardClaims<C>` is one generic struct for both the
  requested (`ClaimRequest`, with `essential`/`value`/`values`) and the asserted (`ClaimValue`)
  shape of the standard claims, including `Address`.
- **`Provider`** (wallet side): `validate_request` parses a request string (by value, by reference
  or object), fetching `request_uri` when needed and verifying the request JWT with the key its `kid`
  names; `validate_request_with_keys` with the keys the caller looks up for its client
  (`openid_federation`); `validate_request_with_x509` with the leaf of its `x5c` chain, once the chain
  validates against the trust anchors the caller gives in an `X509Trust` (`x509_san_dns`,
  `x509_hash`; the pure `x509::verify_request_object` does the same for a Request Object at hand,
  ADR 0005). All three take a Request Object only under `request_object_algorithms` and verify it
  with the `JwsVerifier` of the provider's subject;
  `get_matching_signing_algorithm` / `get_matching_subject_syntax_type` intersect what the
  verifier accepts with what the wallet supports; `generate_response`; `send_response` posts the
  response (`direct_post`) or returns it for a redirect.
- **`RelyingParty`** (verifier side): `encode` signs an `AuthorizationRequest<Object<E>>` as a
  JWT. It is generic over `E`, which is how the `oid4vc-manager` flows reuse it for OID4VP requests.
  `validate_response` is for SIOPv2 only: it takes the request that was sent, verifies the signature of
  the ID token and checks that the token answers that request (`IdToken::validate`: `iss` and `sub`
  are the DID that signed it, `aud`, `nonce`, `exp`, `nbf`).

## `oid4vc-manager`

Thin, opinionated wrappers plus the only server in the workspace:

- `ProviderManager` and `RelyingPartyManager` wrap `siopv2::Provider` / `RelyingParty` with
  the lists of supported algorithms and subject syntax types. OID4VP responses are validated with
  `VpTokenValidator`.
- `CredentialIssuerManager<S: Storage>` builds a `CredentialIssuer` whose metadata points at an
  `axum` `Server` with the routes `/.well-known/oauth-authorization-server`,
  `/.well-known/openid-credential-issuer`, `/credential_offer`, `/par`, `/authorize`, `/token`,
  `/credential`, `/notification`, plus an optional extension `Router`. `Storage` is the trait the
  server reads everything from (configurations, codes, token and credential responses, state).
  `Storage::get_credential_response` gets the `ProofKey` the first key proof of the Credential
  Request was verified with, the key to bind the credential to; no claim of the proof, such as its
  `iss`, names the holder. The server reads a request body of up to 2 MiB and answers `413 Payload Too Large` to a longer one; a
  Credential Request with a key proof that carries an ML-DSA-87 key is about 11 kB.
- `methods::KeySubject` is the development `Subject`: `did:key` over an Ed25519 key in an
  identity-kit `KeyStore` (`InMemoryKeyStore` for `KeySubject::new`), signing through `KeySigner` or
  an optional `ExternalSign`. `methods::KeyValidator` (and `KeySubject`'s `Verify`) resolves the
  `kid` of a JWT to an Ed25519 or P-256 `did:key` key, for `EdDSA` and `ES256`; the `kid` must be a
  DID URL naming the key's verification method. `did:key` cannot hold an ML-DSA key, so a subject
  with one resolves its `kid` in its own `Verify`, or proves the key by value in a key proof.
- `tests/` are the end-to-end flows: pre-authorized code (with and without batch and by-reference
  offer), authorization code, SIOPv2 implicit flow over `did:key` and a custom method, OID4VP
  implicit flow, all over `wiremock` and an in-memory `Storage`.

## Cross-cutting conventions

- **Serde**: `#[skip_serializing_none]` on wire structs, `#[serde(flatten)]` for composition,
  `#[serde(untagged)]` for one-of shapes, `MustBe!("vp_token")` for fixed values, newtypes with
  validation (`nutype`) for constrained strings. Unknown fields are kept where the spec allows
  extension (`other: JsonObject`) and otherwise ignored, serde's default; only `siopv2`'s standard
  claims use `deny_unknown_fields`.
- **Async**: `tokio`, `async-trait` on the object-safe traits, `impl Future` on `Extension`.
- **HTTP** (`oid4vc_core::http`): the `Wallet` and the SIOPv2 `Provider` fetch URLs the other party
  chooses, so their default client is hardened: HTTPS only over `rustls` with `ring`, no redirects,
  host names that resolve to no public address refused, no proxy, a ten-second timeout, behind the
  `PublicHosts` middleware for non-public IP literals, which never reach the resolver. Every body is
  read with `read_body`, at most `MAX_RESPONSE_BODY` (1 MiB). `reqwest-middleware` + `reqwest-retry`
  (exponential backoff) wrap every client. The client is per instance, with no process-wide state: an
  application with a policy of its own (pinned roots, a test CA or local endpoints in development, a
  proxy) gives its `reqwest::Client` to `Wallet::with_http_client` and `Provider::with_http_client` (or
  `ProviderManager::with_http_client`), and the protections are then its own. The `Provider` hands its
  client to the `Extension` functions that fetch `client_metadata_uri`. A `request_uri`,
  `credential_offer_uri` or `client_metadata_uri` gives access to what it points at, so a failed fetch
  of one, and a failed body read, is reported without the URL (`send_without_url`,
  `error_without_url`): at most the host is named. The `Provider` sends its response the same way,
  and logs only the host of the `redirect_uri` or `response_uri`.
- **Errors**: `thiserror` enums where the type is new (`VpTokenValidationError`,
  `DcqlQueryError`, `OID4VCError<T>`); `anyhow::Result` on most older APIs (see Known gaps).
- **Tracing**: `tracing` spans and events on the public entry points (`#[tracing::instrument]`).
- **Features**: `utoipa` (`oid4vc-core`, `oid4vci`), `test-utils` (`oid4vc-core`). Both off by
  default.
- **Formatting**: `rustfmt.toml` with `max_width = 120`; clippy at `-D warnings`.

## Known gaps

Named so that work on them is deliberate, not accidental:

- **Error handling**: much of the public API returns `anyhow::Result`, and the crate code has
  several hundred `unwrap`/`expect` calls, some in parsing paths. Issue #78 (OID4VC error
  responses) is the umbrella for moving to typed errors that map to the specifications' error
  responses.
- **Validator coverage**: `VpTokenValidator` handles `jwt_vc_json`, `dc+sd-jwt`, `vc+sd-jwt` and
  `mso_mdoc` with a device signature; `ldp_vc` returns `UnsupportedFormat`. `trusted_authorities` are parsed but not
  verified: presentations for a query with them are rejected unless the verifier opts into
  `TrustedAuthoritiesPolicy::Ignore` (issue #191).
- **Response modes**: `direct_post` and `direct_post.jwt` only; no signed responses (JARM), no
  Digital Credentials API transport.
- **SIOPv2**: the JWK thumbprint subject syntax type is parsed but no `Subject` produces it
  (issue #8); `client_metadata_uri` is not resolved for syntax types (TODO); draft 13 is old.
- **Signed metadata**: `signed_metadata` is carried but not verified.
- **Workspace-level lints absent** (`unsafe_code`, `missing_docs`, clippy `dbg_macro` and
  friends). Tracked in [`PLAN.md`](PLAN.md), Phase D.

### identity-kit migration map

Done; no `identity_*`, `did_url`, `did-key` or `sd-jwt-payload` code remains. DID syntax
(`DidMethod`'s conversion and the test subjects) uses `identity_kit::did::Did` instead of `did_url`, and
`KeySubject` uses `identity_kit::methods::key` and `keys::{InMemoryKeyStore, KeySigner}` instead of
`did-key`. `VpTokenValidator` validates with `identity_kit::vc::validation` and
`identity_kit::sd_jwt_vc`, over `resolver::KeyResolver`, `jose::JwsVerifier` and
`vc::validation::StatusCheck`, which replace `SignatureVerifier`, `VerificationMaterialResolver` and
`CredentialStatusVerifier`. `VerifiablePresentationJwt` carries `identity_kit::vc::{Presentation,
PresentationV2}` instead of `identity_credential`'s `Presentation<CRED>`. `Sign`, `Verify`,
`Subject`, `Extension` and `oid4vc_core::jwt` use `identity_kit::jose::{JwsAlgorithm, JwsHeader, Jwk,
JwsVerifier}` instead of `jsonwebtoken` ([ADR 0003](adr/0003-identity-kit-jose.md)).

## Conformance and CI

What CI enforces, and what [`PLAN.md`](PLAN.md) adds:

- Today (`.github/workflows/`): `qa.yml` with `cargo fmt --all --check`, clippy `-D warnings`, tests
  on Linux/macOS/Windows, the feature matrix (`cargo hack check --workspace --each-feature`),
  rustdoc with `-D warnings` and an MSRV build from `rust-version`, all `--locked` against the committed `Cargo.lock`, behind
  one aggregate `QA` check; `audit.yml` and `license.yml` with `cargo deny` (`deny.toml`: advisories
  daily and on manifest changes; licenses, bans and sources on manifest changes); `coverage.yml`
  via `cargo-llvm-cov` and Codecov (informational); `pr-title.yml` for the Conventional Commit
  title; `fuzz.yml` running the `cargo-fuzz` targets of `fuzz/` (seeded from `*/tests/examples`)
  for a minute per pull request and ten minutes nightly; and `cargo publish --dry-run --workspace`
  in QA, which packages and builds the five crates as crates.io would receive them.
- Release: `release-plz.yml` keeps a release pull request up to date and publishes on its merge
  ([`RELEASE.md`](RELEASE.md)).

## References

- OID4VCI 1.0: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html
- OID4VCI Interactive Authorization (draft, Digital Credentials Protocols WG): https://openid.net/wg/digital-credentials-protocols/specifications/
- OID4VP 1.0: https://openid.net/specs/openid-4-verifiable-presentations-1_0.html
- SIOPv2 draft 13: https://openid.net/specs/openid-connect-self-issued-v2-1_0-13.html
- OAuth 2.0 Rich Authorization Requests (RFC 9396), Pushed Authorization Requests (RFC 9126),
  JWT-Secured Authorization Request (RFC 9101), PKCE (RFC 7636)
- SD-JWT (RFC 9901), SD-JWT VC: https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/
- W3C VC Data Model 1.1 and 2.0, VC-JOSE-COSE
- identity-kit design: https://github.com/impierce/identity-kit/blob/main/docs/DESIGN.md
