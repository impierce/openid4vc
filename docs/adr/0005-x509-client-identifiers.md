# ADR 0005: Verifying `x509_san_dns` and `x509_hash` clients

- Status: accepted
- Date: 2026-12-17

## Context

OpenID4VP 1.0, Section 5.9.3 defines two Client Identifier Prefixes for Verifiers identified by an
X.509 certificate. The Request Object "MUST be signed with the private key corresponding to the
public key in the leaf X.509 certificate of the certificate chain added to the request in the `x5c`
JOSE header", and "the Wallet MUST validate the signature and the trust chain".

- `x509_san_dns:<name>`: the name "MUST be a DNS name and match a `dNSName` Subject Alternative
  Name (SAN) entry in the leaf certificate". Unless the Wallet trusts the Client Identifier
  otherwise, "the FQDN of the `redirect_uri` value MUST match the Client Identifier without the
  prefix".
- `x509_hash:<hash>`: "the base64url-encoded value of the SHA-256 hash of the DER-encoded X.509
  certificate".
- Both: "All Verifier metadata other than the public key MUST be obtained from the
  `client_metadata` parameter."

The specification leaves to the Wallet which certificates it trusts, and is silent or loose on a
few points this library has to decide: whether the `redirect_uri` rule covers a `response_uri`,
how DNS names compare, what a wildcard name matches, and how the caller says which clients may
choose their `redirect_uri`.

`siopv2::Provider::validate_request` verifies a Request Object with the key its `kid` names, and
already refuses Client Identifiers with these prefixes on that path (impierce/openid4vc#255).

## Decision

1. **Trust anchors come from the caller.** `X509Trust` wraps an identity-kit `X509Resolver`,
   built from the anchors the Wallet configures; the library ships none and never falls back to the
   Web PKI roots of the TLS client. Chain validation is identity-kit's (`rustls-webpki`): signatures,
   validity periods, CA and path length constraints, name constraints on DNS names, key usage, a
   leaf that is neither a CA nor self-signed, at most ten certificates.
2. **A separate entry point.** `Provider::validate_request_with_x509(request, &X509Trust)` verifies
   requests of these two prefixes and refuses every other prefix; `validate_request` refuses these
   two, signed or not, and so does `validate_request_with_keys`, whatever keys its caller looks up
   (with `verifier_attestation:` and `redirect_uri:`, which looked-up keys cannot authenticate
   either), so a caller cannot verify an X.509 client by accident without trust anchors.
   It returns the request and an `X509Client`: the DNS name or hash the certificate authenticated,
   the leaf certificate and the chain, for the Wallet to show and record. The verification itself is
   the pure function `x509::verify_request_object(client_id, request_object, &trust, now,
   accepted_algorithms, verifier)`, which the provider calls after fetching a `request_uri`, with
   the algorithms it takes Request Objects under (`Provider::request_object_algorithms`) and the
   `JwsVerifier` of its subject, as on the other paths.
3. **Only `x5c` is looked at.** A `kid`, `jwk`, `jku` or `x5u` header is ignored; a Request Object
   without `x5c` is refused, and so is a request without a Request Object. The JWS is decoded with
   identity-kit's `CompactJws` and verified by the given `JwsVerifier`: asymmetric algorithms only,
   one of the accepted algorithms, no `crit`, the algorithm has to fit the leaf's key.
4. **`response_uri` is held to the `redirect_uri` rule.** Section 8.2 says "The `response_uri`
   value MUST be a value that the client would be permitted to use as `redirect_uri` when following
   the rules defined in Section 5.9", so the host of a `response_uri` (Response Mode `direct_post`
   and `direct_post.jwt`) has to be the DNS name as well. The host is compared, as "FQDN" says,
   whatever the port and path, and the scheme has to be `https`: the Wallet sends the response "via
   an HTTPS connection" (Section 5.2), and a host is only authenticated over TLS.
   `X509Trust::allowing_plain_http()` also accepts `http`, for local development, and never
   another scheme. Both URIs of a Request Object that has both are held to this. A Request Object with both a `redirect_uri` and a
   `response_uri` has both hosts compared, and is then returned: Section 8.2 forbids it, but that
   is a malformed request, not an unauthenticated one, and the Wallet refuses it where it refuses
   it for other prefixes, sending the error response to a URI the certificate covers.
   `x509_hash` binds no host, and OpenID4VP 1.0 sets no rule for its `redirect_uri` or
   `response_uri`, so neither its host nor its scheme is checked: an `http` or a custom-scheme URI
   is accepted, as for a DID client. Refusing schemes the Wallet does not send responses to is the
   Wallet's.
5. **Trusting a Client Identifier is a list.** `X509Trust::with_any_redirect_uri_for(client_ids)`
   names the Client Identifiers, prefix included and compared as written, that may choose another
   host. The Wallet decides how it establishes that trust; the certificate still has to
   authenticate the identifier.
6. **DNS names.** The Client Identifier has to be a DNS name in the preferred name syntax of a
   `dNSName` (letters, digits, hyphens; no trailing dot, no wildcard, no port, not an IPv4
   address; an internationalized name in its `xn--` form). It compares with the SAN entries
   ASCII-case-insensitively (RFC 5280, Section 7.2), and is returned in lower case so that a Wallet
   records one spelling per Verifier. A wildcard SAN matches nothing, as in identity-kit's
   `X509Certificate::binds`: Section 5.9.3 asks for a matching entry, not RFC 6125 matching. A
   subject common name, an IP address and a URI entry are no DNS names.
7. **Hashes are compared as written.** The identifier has to be exactly the 43 characters of
   base64url without padding of the SHA-256 hash of the leaf's DER; padded, standard base64 or hex
   forms are refused.
8. **`client_metadata` is kept.** Unlike `openid_federation`, whose `client_metadata` "MUST be
   ignored", these prefixes take all Verifier metadata other than the key from it, so the returned
   request carries it unchanged. Its `jwks` are the Verifier's encryption keys, not keys that
   authenticate it.
9. **`iss` is ignored** (Section 5), and `exp` and `nbf` are checked as on the other paths. Both
   are optional, as OpenID4VP 1.0 requires neither: a Request Object without `exp` never expires,
   and refusing a replay of it, by its `nonce` or `state`, is the Wallet's.

## Consequences

- Breaking for a caller that accepted an unsigned request, or a DID-signed Request Object, under
  these prefixes through `validate_request`: neither authenticated the client.
- A Wallet supporting X.509 Verifiers configures trust anchors and dispatches on the prefix:
  `validate_request_with_x509` for these two, `validate_request_with_keys` for `openid_federation`,
  `validate_request` for the rest.
- Revocation (CRL, OCSP) is not checked, as identity-kit does not; a Wallet that needs it checks
  the returned chain itself.
- A Request Object is taken under the provider's algorithms only: those it signs with, unless
  `Provider::with_request_object_algorithms` gives others. A Wallet that accepts X.509 Verifiers
  lists the algorithms of their certificates there, typically ES256.
- A Verifier with an RSA leaf (RS256, PS256) is refused unless the Wallet lists the algorithm and
  builds `siopv2` with its `rsa` feature (identity-kit's `DefaultVerifier` verifies RSA only
  then), or its subject's `JwsVerifier` verifies RSA. Without either, the error is the verifier's:
  "algorithm RS256 is not supported", under "The Request Object is not signed with the key of its
  leaf certificate".
- ES384 is not verified by identity-kit's `DefaultVerifier`, so a Verifier with a P-384 leaf is
  refused until it is, or until the subject's `JwsVerifier` verifies it.
- `siopv2::x509` re-exports identity-kit's `X509Resolver`, `X509Certificate` and `X509Error`, and
  `X509Trust::new` takes an `X509Resolver`: identity-kit is a public dependency of `siopv2`
  (already in `PUBLIC_DEPENDENCIES`, `docs/RELEASE.md`), so an incompatible identity-kit update
  needs a breaking `siopv2` release.
- `verifier_attestation` is still unverified and refused on the `kid` path.
