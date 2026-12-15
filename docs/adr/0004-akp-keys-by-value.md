# ADR 0004: A JWT names an ML-DSA key by value as an `AKP` key

- Status: accepted
- Date: 2026-12-15

## Context

[ADR 0003](0003-identity-kit-jose.md) left JWTs that carry their key in the `jwk` header limited to
`EdDSA` and `ES256` (item 12). An ML-DSA key could be named by `kid` only, which needs an identifier
the verifying side resolves. `did:key` and `did:jwk` hold no ML-DSA key: identity-kit refuses them
for their length. A Wallet whose key is an ML-DSA key therefore needed a DID method of its own to
prove that key to a Credential Issuer.

The OpenID4VCI key proof with a `jwk` header (OpenID4VCI 1.0, Appendix F.1) is the way to prove a
key without an identifier, and RFC 9964 defines the JWK of an ML-DSA key: key type `AKP` with `alg`
(required, the parameter set), `pub` (the public key) and `priv` (the seed).

## Decision

1. `jwt::JWK_ALGORITHMS` are `EdDSA`, `ES256`, ML-DSA-44, ML-DSA-65 and ML-DSA-87.
   `jwt::decode_with_jwk` and `jwt::encode_with_jwk` take the three ML-DSA algorithms, and through
   them `CredentialIssuer::validate_proofs_for_configuration`, `Proof` and `Wallet`. No signature
   of a function changes.
2. The one form of such a key (ADR 0003, item 12) has `kty`, `alg` and `pub`: the members the
   thumbprint of an `AKP` key is computed from (RFC 9964, Section 6). `alg` is part of the form,
   unlike for an `OKP` or `EC` key, because an `AKP` key is a key of one parameter set. `kid`,
   `use`, `key_ops`, `x5c` and members of the sender's own are neither acted on nor returned, as for
   the other key types.
3. `oid4vc_core::jwt` checks the key before the verifier is called, so the checks hold for any
   `JwsVerifier`:
   - `kty` is `AKP`;
   - `alg` is there and is the `alg` of the header. A key of ML-DSA-44 is not used for a JWT
     signed with ML-DSA-65, whatever the length of its `pub`, and an `AKP` key without `alg` is
     refused;
   - `pub` is base64url without padding, in the one text its bytes have, and has the length of
     the parameter set: 1312, 1952 or 2592 bytes (FIPS 204, Table 2). Every byte string of that
     length is a public key, so the length is all there is to check;
   - `priv` is refused, as every private member was before.
4. `jwt::public_jwk(public_key, algorithm)` takes ML-DSA too and returns the `AKP` key of the
   bytes. A sibling function was not added: `public_jwk` already is "the bytes of a public key and
   an algorithm give the key in its one form", and the algorithm selects the key type and the
   length. An implementation of `Verify` that holds its key as a `Jwk` returns it as it is;
   `encode_with_jwk` writes the one form of either, and refuses a key that is not an `AKP` key of
   the algorithm of the header.
5. Which algorithms are accepted is decided as before (ADR 0003, item 7): the list the Credential
   Issuer passes, narrowed by `proof_signing_alg_values_supported` of the Credential
   Configuration. `CredentialIssuerManager` still takes key proofs in `EdDSA` and `ES256` unless
   set otherwise, so no Credential Issuer takes ML-DSA key proofs without being told to.
   `Wallet::select_signing_algorithm` offers ML-DSA for a `jwk` proof under the rule it has for a
   `kid` proof: the first algorithm of the Wallet that the Credential Issuer lists.
6. Lengths. A key proof with an ML-DSA key in its header is 5.8, 8.1 and 11.1 kB for the three
   parameter sets: the key is in base64url in the `jwk`, the header in base64url again, and the
   signature is 2420, 3309 and 4627 bytes. `oid4vc_core::jwt` and the types of `oid4vci` have no
   limit on the length of a JWT, a header or a Credential Request. The server of `oid4vc-manager`
   reads a request body of up to 2 MiB and answers `413 Payload Too Large` to a longer one; that
   was the default of `axum` and is now set by the server.

## Consequences

- A Wallet whose only key is an ML-DSA key gets a credential from a Credential Issuer that binds
  to a JWK (`cryptographic_binding_methods_supported` has `jwk`) and takes the algorithm, without
  an identifier for the key.
- `ProofKey::Jwk` can hold an `AKP` key. Code that binds a credential to the returned key and
  looks at its `kty` has a third key type to handle.
- An `AKP` key is accepted for ML-DSA only. The key type is not limited to ML-DSA by RFC 9964; an
  `AKP` key of another algorithm is refused, as a JWT signed with that algorithm is.
- ML-DSA keys named by `kid`, and the `jwk` path for `EdDSA` and `ES256`, are unchanged.
- Breaking: the type of `jwt::JWK_ALGORITHMS` is `[JwsAlgorithm; 5]`, where it was
  `[JwsAlgorithm; 2]`. `jwt::public_jwk`, `jwt::encode_with_jwk` and `jwt::decode_with_jwk` take
  ML-DSA where they returned an error.
- `Wallet::get_credential` can send another algorithm for a `jwk` proof than before: a Wallet whose
  first algorithm is ML-DSA, facing a Credential Issuer that lists it or lists no proof types, signs
  its proof with ML-DSA where it signed with `EdDSA` or `ES256`. A Credential Issuer that lists no
  proof types and takes only `EdDSA` and `ES256` refuses that proof.
