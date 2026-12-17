# ADR 0003: JWTs are signed and verified with identity-kit's JOSE types

- Status: accepted
- Date: 2026-12-15

## Context

The workspace had two JOSE stacks. Credentials and presentations were validated with identity-kit
(`resolver::KeyResolver`, `jose::JwsVerifier`), everything else (Request Objects, ID Tokens, key
proofs, the `kid`-based `Validator`) with `jsonwebtoken`: its `Algorithm` in the signatures of
`Sign`, `Subject` and `Extension`, its `Header` in `jwt::encode`, its `Jwk` and `JwkSet` in the
key-by-value paths and its `DecodingKey` for verification.

`jsonwebtoken`'s `Algorithm` is a closed enum without the ML-DSA algorithms of RFC 9964, and its
`Jwk` has no `AKP` key type. A subject holding an ML-DSA key could therefore not be asked to sign,
a relying party could not list `ML-DSA-65`, and `Verify::public_key`, which returned the bytes of a
key without its type, could not hand such a key to the verification.

## Decision

### Types

1. No crate of the workspace depends on `jsonwebtoken`. Algorithms are
   `identity_kit::jose::JwsAlgorithm`, headers that are written `JwsHeader`, keys `Jwk`, and a
   signature is checked by a `JwsVerifier`. `oid4vc_core::jwt` re-exports these types and what an
   implementation of the traits needs next to them (`DefaultVerifier`, `VerificationError`,
   `KeyType`, `JwkError`, `UnknownAlgorithm`), and the other crates of the workspace use the
   re-exports: a crate that only implements `Sign`, `Verify` or `Subject` needs no dependency on
   identity-kit of its own.
2. `Verify::public_key` returns a `Jwk` instead of bytes. The alternative, replacing `Verify` by
   identity-kit's `KeyResolver`, was not taken: `Verify` is what `Subject` implementations and
   `Validator` are built on, a `Jwk` is all the verification needs, and an implementation that has
   a `KeyResolver` can call it from `public_key`. `jwt::public_jwk` builds the `Jwk` of an Ed25519
   or P-256 key from the bytes the method returned before.
3. `Sign` and `Subject` keep their shape; only the type of `algorithm` changes.
4. A JWK Set is `oid4vc_core::jwt::JwkSet`, a struct with `keys: Vec<Jwk>` (RFC 7517, Section 5);
   identity-kit has no public type for it. Reading one skips the entries that are no key the
   library can read (RFC 7517, Section 5: such keys "SHOULD" be ignored), so one entry of an
   unknown type does not cost the others. An entry of a known type is skipped when it lacks the
   members of that type or holds a value that is no key of it, such as an `x` that is not base64url
   or not of the length of the curve; `decode_with_jwks` takes no such key from a set built in
   code either. `find(kid)` returns the key with a `kid`. It has no `Hash`, because `Jwk` has none.
5. A header that was received is `oid4vc_core::jwt::Header`, not `JwsHeader`: it keeps the members
   as they were sent and the algorithm as a name. `alg()` is that name, `algorithm()` the
   `JwsAlgorithm` of that name, `has(name)` whether a member is there, `null` included.
6. Algorithm names in metadata are kept as they are written. `id_token_signed_response_alg` is an
   `AlgorithmName`, and `AlgValues` keeps every entry of the list: an entity may name algorithms the
   library does not know, and its metadata has to read and write back unchanged. `algorithm()` and
   `algorithms()` give the ones the library knows, and the negotiation of `Provider` uses those.

### Verification

7. Every function that verifies takes the algorithms the verifying side accepts:
   `jwt::decode`, `jwt::decode_with_jwk`, `jwt::decode_with_jwks` and `Validator::decode` have an
   `accepted_algorithms` argument, and a JWT signed with another algorithm is refused before any
   key is resolved (RFC 8725, Section 3.1). There is no default list: what a verifier or a build
   could verify is never what is accepted. The callers pass what they listed:
   - `RelyingParty::validate_response` and `Extension::decode_authorization_response` take the
     list; `RelyingPartyManager` passes its `supported_signing_algorithms`.
   - `Provider::validate_request` and `validate_request_with_keys` accept the provider's
     `supported_signing_algorithms`, or the algorithms set with
     `Provider::with_request_object_algorithms` for a provider that takes Request Objects in other
     algorithms than it signs with.
   - `CredentialIssuer::validate_proofs` and `validate_proofs_for_configuration` take the list. A
     Credential Configuration that lists `proof_signing_alg_values_supported` narrows it: a proof
     has to be signed with an algorithm of both. `CredentialIssuerManager` has
     `proof_signing_algorithms`, `EdDSA` and `ES256` unless set otherwise. For each Credential
     Configuration with `jwt` key proofs, its metadata lists the algorithms of both, and leaves out
     a configuration with none. A configuration whose only `cryptographic_binding_methods_supported`
     entry is `jwk` lists only those of them in `JWK_ALGORITHMS`; one that also lists another
     binding method is not narrowed this way. A configuration without `jwt` key proofs is listed
     unchanged. With no configuration left, there is no Credential Offer: `credential_offer` fails,
     and the Credential Offer endpoint answers `500 Internal Server Error`.
8. What does not depend on the verifier is checked in `oid4vc_core::jwt`, before the verifier is
   called, so that it holds for any `JwsVerifier`:
   - the key is of the type and curve the header's algorithm signs with, and an `AKP` key names
     that algorithm in its `alg` (every path);
   - the key is for verifying signatures with that algorithm: `use` absent or `sig`, `key_ops`
     absent or with `verify`, `alg` absent or the same (`decode` and `decode_with_jwks`);
   - the header has no `crit` member, whatever its value, `null` included (every path);
   - no object of the header or of the payload has a member name twice, at any depth (every path,
     and the functions that only read a header);
   - the payload is a JSON object.
9. Reading a header does not depend on its algorithm. `jwt::decode_header` and `jwt::extract_header`
   read `kid`, `typ` and the name of the algorithm of any JWT, also one signed with an algorithm the
   library does not verify. An algorithm that is unknown, or a shared secret (`HS256`, `HS384`,
   `HS512`, refused by name so that the reason is in the error), is refused where verification
   starts: by `Header::algorithm` and by every function that takes `accepted_algorithms`.
   `utils::did::extract_normalized_did_kid_from_jwt` reads the header in the same way. For a `kid`
   that is relative (`#key-1`) it also reads `iss` from the payload, which is not verified and not
   checked for a member name twice: of two `iss` members it takes the last. The functions of
   `oid4vc_core::jwt` that verify refuse such a payload (8).
10. `Verify::jws_verifier` is a new provided method that returns `DefaultVerifier`. The functions
    of `oid4vc_core::jwt` that verify take the verifier as an argument, and the callers of the
    workspace pass the one of their `Validator` or `Subject`. An application that verifies in
    another way (an HSM, an algorithm `DefaultVerifier` does not implement) overrides the method.
    A type that wraps another `Verify` has to forward `jws_verifier`: left to the default, it
    verifies with `DefaultVerifier` whatever the wrapped type verifies with, so what the wrapped
    verifier adds (another algorithm, a key in an HSM) fails to verify and what it refuses beyond
    `DefaultVerifier` is no longer refused. The method stays provided all the same: making it
    required would put the same line into every implementation to protect the few that wrap
    another. The rule is in the doc comment of the method, and what `oid4vc_core::jwt` checks
    itself (8) does not depend on it.
11. `jwt::verify` does not validate claims. Registered claims (`exp`, `nbf`, `aud`) stay with the
    callers, as before.
12. JWTs that carry their key in the `jwk` header (`jwt::decode_with_jwk`, `jwt::encode_with_jwk`,
    `jwt::public_jwk`) stay limited to `EdDSA` and `ES256`. The key is written, verified with and
    returned in one form: the public members of its type (`kty`, `crv`, `x` and, for P-256, `y`).
    Whatever else a sender put into the `jwk` (`kid`, `use`, `key_ops`, `alg`, `x5c`, members of
    its own) is neither acted on nor returned, so that the same key is the same `ProofKey::Jwk`.
    [ADR 0004](0004-akp-keys-by-value.md) adds ML-DSA keys to this path, as `AKP` keys.

### Features

13. `oid4vc-core` enables identity-kit's `ml-dsa` feature, so `DefaultVerifier` always verifies
    `EdDSA`, `ES256` and ML-DSA-44, ML-DSA-65 and ML-DSA-87. Two features of `oid4vc-core` add to
    that, and `oid4vci`, `oid4vp`, `siopv2` and `oid4vc-manager` have features of the same names
    and the same defaults that pass them on:
    - `secp256k1`, on by default in every crate: `ES256K`. Before, only `oid4vp` enabled it, so
      whether a JWT signed with `ES256K` verified depended on `oid4vp` being in the build.
    - `rsa`, off by default in every crate: `RS256` and `PS256`. It adds the `rsa` crate, which is
      used for verifying only. `Cargo.lock` has `rsa` 0.10, the release that fixes
      RUSTSEC-2023-0071, so `deny.toml` needs no entry for it.

    The crates of the workspace depend on one another without default features and pass their own
    on, so `default-features = false` on the crates an application depends on turns `secp256k1`
    off. Cargo builds identity-kit once for a build, with the features any crate of it asks for:
    what `DefaultVerifier` can verify is a property of the build. What is accepted is not, for the
    JWTs that are verified against a list of accepted algorithms: Request Objects, ID Tokens and
    key proofs (7). VP Tokens and the credentials in them have no such list. `VpTokenValidator`
    takes no accepted algorithms and verifies with its `JwsVerifier`, `DefaultVerifier` unless
    another is given: a presentation or a credential signed with any algorithm that verifier
    verifies is accepted, so a build with `rsa` also accepts those signed with `RS256` and `PS256`.

## Consequences

- ML-DSA works wherever a key is named by `kid`: key proofs, ID Tokens, Request Objects, VP
  Tokens, the algorithm negotiation of `Provider`, `ProviderManager` and `Wallet`, `AlgValues` and
  `id_token_signed_response_alg`. `did:key` and `did:jwk` cannot hold ML-DSA keys, so
  `KeySubject` and `KeyValidator` stay with Ed25519 and P-256; a subject with an ML-DSA key
  resolves its `kid` another way, or proves the key by value in a key proof
  ([ADR 0004](0004-akp-keys-by-value.md)).
- Breaking for every implementation of `Sign`, `Verify`, `Subject` and `Extension`, and for every
  caller that names an algorithm, builds a header, passes a JWK Set or verifies a JWT.
- The application no longer chooses a crypto backend for `jsonwebtoken`. identity-kit still
  depends on the crate, for the conversions to its types (`Jwk::to_decoding_key`), so it stays in
  `Cargo.lock`; none of its cryptography is called.

### What behaves differently

Algorithms:

- A JWT is accepted only when its algorithm is one the caller listed (7). Before, `jwt::decode`
  accepted `EdDSA` and `ES256`, `decode_with_jwks` every algorithm with a public key that
  `jsonwebtoken` knew, and neither could be told otherwise.
- `ES256K` and ML-DSA-44, ML-DSA-65 and ML-DSA-87 are new.
- `RS256` and `PS256` verify with the `rsa` feature only.
- `RS384`, `RS512`, `PS384`, `PS512` and `ES512` are not algorithms of identity-kit: no JWT signed
  with one is verified, and no `JwsVerifier` can change that, because `JwsAlgorithm` has no value
  for them. `decode_with_jwks` verified the four RSA ones before. Metadata that names them still
  reads and writes back (6).
- `ES384` is an algorithm by name, but `DefaultVerifier` does not verify it. Before,
  `decode_with_jwks` did.

Headers and payloads:

- `JwsHeader::new` sets no `typ`, where `jsonwebtoken::Header::new` set `JWT`. A caller that needs
  the header adds it with `with_typ`; the ID Token of `siopv2` is written with it.
- A header is written with `alg` first, then `typ` and `kid`; before, `typ` came first. Nothing
  that reads a JWT may depend on the order of its header.
- A `crit` member is refused whatever its value, `null` included, on every path. That held before
  for `decode_with_jwk`, `decode_with_jwks` and key proofs. `decode`, the `kid` path of
  `Validator`, refused a `crit` that was not `null`, and `b64: false`, through `jsonwebtoken`, and
  let `"crit": null` pass: that is refused now.
- A member name twice in the header or in the payload is refused at any depth, on every path and
  by the functions that only read a header. Before, it was refused for the members the header and
  claims types name (`alg`, `kid`, `typ`, `aud`, `nonce`, `exp` and the like) and not for others.
- The payload has to be a JSON object on every path, also where the claims type would read another
  JSON value (8).
- An `alg` that is no string, an `x5c` that is no array of strings, and a `typ`, `kid` or `jwk` of
  the wrong JSON type are refused when the header is read. `kid`, `jwk` and `x5c` that are `null`
  count as present where a JWT has to name its key in exactly one way.
- `jwt::extract_header` returns the name of the algorithm as a string.

Keys:

- `Verify::public_key` returns a `Jwk`.
- A key has to fit the algorithm of the header, and on the `kid` and JWK Set paths its `use`,
  `key_ops` and `alg` have to allow the verification (8). Before, `decode` took bytes, which carry
  no such members.
- `decode_with_jwk` refuses a `jwk` with a private member, and returns the key in its canonical
  form (12): `ProofKey::Jwk` holds an `identity_kit::jose::Jwk` with the public members of its type
  only, where it held the `jsonwebtoken` key with everything the sender had put into it.
  `encode_with_jwk` writes the key in the same form.
- `jwt::public_jwk` refuses bytes that are no point of the curve; before it only looked at their
  length.
- Ed25519 signatures are verified strictly, as identity-kit does for credentials.
- `JwkSet` is a type of this workspace: `keys` and `find`, without the `Hash` of the
  `jsonwebtoken` type. A set with an entry that is no key reads without that entry.

Metadata:

- `id_token_signed_response_alg` is an `AlgorithmName`, and `AlgValues` holds every entry of the
  list as it was written. Before, a name `jsonwebtoken` did not know made
  `id_token_signed_response_alg` fail the client metadata, and `AlgValues` dropped the entries it
  could not read. `AlgValues::of` builds the list from algorithms.

### For those who implement or wrap the traits

- An implementation of `Verify` returns a `Jwk`; `jwt::public_jwk` makes one of the bytes of an
  Ed25519 or P-256 key, and of an ML-DSA key since [ADR 0004](0004-akp-keys-by-value.md).
- A wrapper around a `Verify` forwards `jws_verifier` (10).
- `KeyStoreSubject` of the `test-utils` feature signs any header it is given with
  `sign_as_is`, unchecked: it is for tests of what a verifier refuses.
