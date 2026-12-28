# ADR 0006: Verifying mdocs with the target of the response

- Status: accepted
- Date: 2026-12-26

## Context

The device signature of an mdoc covers a `SessionTranscript`. For OpenID4VP invoked with redirects,
OpenID4VP 1.0, Appendix B.2.6.1 puts in it a hash over four values: the `client_id`, the `nonce`, the
`response_uri` or `redirect_uri`, and the JWK Thumbprint of the key an encrypted response is encrypted
to. `VpTokenValidator::validate_vp_token` takes the first two only, which is all that the other formats
bind a presentation to.

The format itself (CBOR, COSE, the Mobile Security Object) is needed to issue and to hold mdocs too,
without OpenID4VP.

## Decision

1. **identity-kit has the format, `oid4vp` the binding.** `oid4vp::mdoc` computes the
   `SessionTranscript` and nothing else of an mdoc. No other mdoc, CBOR or COSE library is used.
2. **`ResponseTarget` holds the two values the validator lacks**, and is the same type for the Wallet
   and the Verifier. The URI is a string and not a `Url`: the hash is over the characters of the
   request, and a `Url` normalizes them.
3. **A second entry point, `validate_vp_token_sent_to`.** `validate_vp_token` keeps its signature, so
   verifiers without mdocs change nothing. It refuses an mdoc with holder binding
   (`MissingResponseTarget`) rather than accept one whose binding it did not check.
4. **The document type is checked in the validator**, against the `doctype_value` of the query. A
   decoded mdoc is the JSON object of its data elements, by namespace and identifier, so that claims
   paths apply to it, and has no document type for `evaluate_dcql_query` to look at.
5. **Only issuer-signed elements are decoded.** Elements the device signed itself are validated and
   left out: the caller could not tell them apart from what the issuer vouches for.
6. **`cose_key` is a key like `jwk` in OpenID4VCI.** A key proof is a JWT, which carries its key in the
   `jwk` header. The issuer accepts that proof for a configuration that binds to `cose_key`, and the
   Wallet makes it.

## Consequences

- A query for an element that only the device signs, such as processed transaction data, is not
  satisfied.
- `deviceMac`, status lists in CWT form and the handover of the Digital Credentials API are not
  supported.
- A Verifier has to remember the `response_uri` and the encryption key of a request until the response
  comes, as it does the `nonce`.
