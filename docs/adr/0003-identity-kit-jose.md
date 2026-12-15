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

1. No crate of the workspace depends on `jsonwebtoken`. Algorithms are
   `identity_kit::jose::JwsAlgorithm`, headers `JwsHeader`, keys `Jwk`, and a signature is checked
   by a `JwsVerifier`. `oid4vc_core::jwt` re-exports these types.
2. `Verify::public_key` returns a `Jwk` instead of bytes. The alternative, replacing `Verify` by
   identity-kit's `KeyResolver`, was not taken: `Verify` is what `Subject` implementations and
   `Validator` are built on, a `Jwk` is all the verification needs, and an implementation that has
   a `KeyResolver` can call it from `public_key`. `jwt::public_jwk` builds the `Jwk` of an Ed25519
   or P-256 key from the bytes the method returned before.
3. `Verify::jws_verifier` is a new provided method that returns `DefaultVerifier`. The functions
   of `oid4vc_core::jwt` that verify (`decode`, `decode_with_jwk`, `decode_with_jwks`) take the
   verifier as an argument, and the callers of the workspace pass the one of their `Validator` or
   `Subject`. An application that verifies in another way (an HSM, an algorithm `DefaultVerifier`
   does not implement) overrides the method.
4. `Sign` and `Subject` keep their shape; only the type of `algorithm` changes.
5. `oid4vc-core` enables identity-kit's `ml-dsa` feature, so that `DefaultVerifier` verifies
   ML-DSA-44, ML-DSA-65 and ML-DSA-87. It does not enable `rsa`: an application that has to verify
   `RS256` or `PS256` (a Request Object of a verifier with an RSA key in its `jwks`) enables that
   feature of identity-kit itself.
6. `jwt::verify` validates what it validated before and nothing else: the header, the algorithm
   against the one the caller expects, the signature, and that the payload is a JSON object that
   reads as the claims type. Registered claims (`exp`, `nbf`, `aud`) stay with the callers.
7. Shared-secret algorithms are refused by name. identity-kit has no `HS256`, so such a JWT would
   fail as "unknown algorithm" anyway; `jwt::decode_header` refuses `HS256`, `HS384` and `HS512`
   explicitly so that the reason is in the error and the refusal does not depend on what the
   vocabulary of a dependency happens to contain.
8. The `crit` rule (a JWT with a `crit` header is refused, whatever its value) is checked on the
   raw header in `jwt::verify` for every path, in addition to identity-kit's own check.
9. A JWK Set is `oid4vc_core::jwt::JwkSet`, a struct with `keys: Vec<Jwk>` (RFC 7517, Section 5);
   identity-kit has no public type for it.
10. JWTs that carry their key in the `jwk` header (`jwt::decode_with_jwk`, `jwt::encode_with_jwk`,
    `jwt::public_jwk`) stay limited to `EdDSA` and `ES256`. `decode_with_jwk` additionally refuses
    a `jwk` with private parameters.

## Consequences

- ML-DSA works wherever a key is named by `kid`: key proofs, ID Tokens, Request Objects, the
  algorithm negotiation of `Provider`, `ProviderManager` and `Wallet`, `AlgValues` and
  `id_token_signed_response_alg`. `did:key` and `did:jwk` cannot hold ML-DSA keys, so
  `KeySubject` and `KeyValidator` stay with Ed25519 and P-256; a subject with an ML-DSA key
  resolves its `kid` another way.
- Breaking for every implementation of `Sign`, `Verify`, `Subject` and `Extension` and for every
  caller that names an algorithm, builds a header or passes a JWK Set.
- `JwsHeader::new` sets no `typ`, where `jsonwebtoken::Header::new` set `JWT`. A caller that needs
  the header adds it with `with_typ`.
- The set of algorithms is identity-kit's: `ES256K` and ML-DSA are new; `RS384`, `RS512`, `PS384`
  and `PS512` are no longer known, and `ES384` is known by name but not verified by
  `DefaultVerifier`. `AlgValues` and `decode_with_jwks` follow.
- The verification is identity-kit's: Ed25519 signatures are verified strictly, a JWS with
  `b64: false` is refused, and a key whose `alg`, `use` or `key_ops` does not allow the
  verification is refused on every path.
- The application no longer chooses a crypto backend for `jsonwebtoken`. identity-kit still
  depends on the crate, for the conversions to its types (`Jwk::to_decoding_key`), so it stays in
  `Cargo.lock`; none of its cryptography is called.
