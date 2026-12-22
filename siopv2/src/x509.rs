//! Request Objects of Verifiers identified by an X.509 certificate: the `x509_san_dns` and `x509_hash` Client
//! Identifier Prefixes ([OpenID4VP 1.0, Section
//! 5.9.3](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-5.9.3)).
//!
//! Such a request "MUST be signed with the private key corresponding to the public key in the leaf X.509 certificate
//! of the certificate chain added to the request in the `x5c` JOSE header", and "the Wallet MUST validate the
//! signature and the trust chain". Which certificates a Wallet trusts is its own configuration: [`X509Trust`] holds the
//! trust anchors it gives, and no certificate is trusted because a request carries it or because a TLS client would
//! trust it. [`crate::Provider::validate_request_with_x509`] fetches and verifies a request; [`verify_request_object`]
//! verifies a Request Object the caller has.
//!
//! The choices the specification leaves open are recorded in `docs/adr/0005-x509-client-identifiers.md`.

use crate::provider::{ensure_typ, ensure_valid_at};
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use identity_kit::jose::CompactJws;
use oid4vc_core::{
    authorization_request::{AuthorizationRequest, Object},
    jwt::{JwsAlgorithm, JwsVerifier, ensure_no_critical_extension, ensure_no_duplicate_members},
};

pub use identity_kit::resolver::{X509Certificate, X509Error, X509Resolver};

/// The Client Identifier Prefix of a Verifier whose Client Identifier is a DNS name of its certificate.
pub const SAN_DNS_PREFIX: &str = "x509_san_dns:";
/// The Client Identifier Prefix of a Verifier whose Client Identifier is the hash of its certificate.
pub const HASH_PREFIX: &str = "x509_hash:";

/// The most bytes one certificate of an `x5c` header may have, DER-encoded. A certificate with a post-quantum key and
/// signature (ML-DSA-87) is under 12 KiB; the limit bounds what a request makes the Wallet decode and parse.
pub const MAX_CERTIFICATE_LENGTH: usize = 64 * 1024;

/// Which Verifiers a Wallet accepts under the `x509_san_dns` and `x509_hash` Client Identifier Prefixes: those whose
/// certificate chains validate against the trust anchors of an [`X509Resolver`].
///
/// A Verifier with the `x509_san_dns` prefix may send its response to, and redirect to, URLs of its DNS name only:
/// "If the Wallet can establish trust in the Client Identifier authenticated through the certificate, e.g. because the
/// Client Identifier is contained in a list of trusted Client Identifiers, it may allow the client to freely choose
/// the redirect_uri value. If not, the FQDN of the redirect_uri value MUST match the Client Identifier without the
/// prefix x509_san_dns:" (OpenID4VP 1.0, Section 5.9.3). [`Self::with_any_redirect_uri_for`] is that list. The same
/// holds for a `response_uri`, which "MUST be a value that the client would be permitted to use as redirect_uri"
/// (OpenID4VP 1.0, Section 8.2). These URLs have to be `https`: the Wallet sends the response "via an HTTPS
/// connection" (OpenID4VP 1.0, Section 5.2). [`Self::allowing_plain_http`] lets a local development setup use `http`.
#[derive(Clone, Debug)]
pub struct X509Trust {
    resolver: X509Resolver,
    any_redirect_uri: Vec<String>,
    plain_http: bool,
}

impl X509Trust {
    /// Trusts the certificate chains that validate against the trust anchors of `resolver`.
    pub fn new(resolver: X509Resolver) -> Self {
        Self {
            resolver,
            any_redirect_uri: Vec::new(),
            plain_http: false,
        }
    }

    /// Accepts an `http` `redirect_uri` or `response_uri` on the DNS name of an `x509_san_dns` client, next to
    /// `https`, for local development against a Verifier without TLS. No other scheme is accepted. Never for a
    /// production Wallet: the response would travel in the clear.
    pub fn allowing_plain_http(mut self) -> Self {
        self.plain_http = true;
        self
    }

    /// Lets the Verifiers with these Client Identifiers, prefix included (`x509_san_dns:verifier.example`), choose a
    /// `redirect_uri` or `response_uri` on another host than their DNS name. A Client Identifier is compared as it is
    /// written; it is still authenticated by its certificate.
    pub fn with_any_redirect_uri_for<I, S>(mut self, client_ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.any_redirect_uri.extend(client_ids.into_iter().map(Into::into));
        self
    }

    /// The resolver whose trust anchors the certificate chains have to validate against.
    pub fn resolver(&self) -> &X509Resolver {
        &self.resolver
    }
}

/// The Verifier of a Request Object verified under `x5c`: what it is identified as, and the certificates it was
/// authenticated with, so that a Wallet can show it and record it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct X509Client {
    /// The Client Identifier without its prefix, as the certificate authenticates it.
    pub identifier: X509ClientIdentifier,
    /// The leaf certificate, whose key signed the Request Object.
    pub certificate: X509Certificate,
    /// The certificates of the `x5c` header as sent, DER-encoded, leaf first.
    pub chain: Vec<Vec<u8>>,
}

/// The Client Identifier of an [`X509Client`], without its prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum X509ClientIdentifier {
    /// `x509_san_dns`: a `dNSName` Subject Alternative Name of the leaf certificate, in lower case. DNS names compare
    /// case-insensitively (RFC 5280, Section 7.2), so the Client Identifier may have been written otherwise.
    SanDns(String),
    /// `x509_hash`: the base64url-encoded SHA-256 hash of the DER-encoded leaf certificate.
    Hash(String),
}

/// Whether `client_id` has the `x509_san_dns` or the `x509_hash` Client Identifier Prefix.
pub fn has_x509_prefix(client_id: &str) -> bool {
    client_id.starts_with(SAN_DNS_PREFIX) || client_id.starts_with(HASH_PREFIX)
}

/// Verifies `request_object`, the Request Object of a request whose `client_id` parameter is `client_id`, at `now`
/// (seconds since the Unix epoch), and returns the request together with its Verifier.
///
/// The Request Object is accepted when:
///
/// 1. `client_id` has the `x509_san_dns` prefix followed by a DNS name, or the `x509_hash` prefix followed by a
///    base64url-encoded SHA-256 hash.
/// 2. Its `typ` is `oauth-authz-req+jwt` (OpenID4VP 1.0, Section 5), it has no `crit` header and it is signed with
///    one of `accepted_algorithms`, an asymmetric algorithm (no `none`, no `HS256`). No object in its header or its
///    payload, at any depth, has a member name twice (RFC 7515, Section 4; RFC 7519, Section 4).
/// 3. Its `x5c` header is an array of one to [`X509Resolver::MAX_CHAIN_LENGTH`] base64-encoded (not base64url)
///    certificates (RFC 7515, Section 4.1.6), each at most [`MAX_CERTIFICATE_LENGTH`] bytes. A `kid`, `jwk`, `jku` or
///    `x5u` header is not looked at: the key is the leaf's, never one a `kid` names.
/// 4. `x509_san_dns`: the DNS name is a `dNSName` Subject Alternative Name of the leaf, compared case-insensitively. A
///    wildcard name matches nothing, nor does a subject common name, an IP address or a URI. `x509_hash`: the hash is
///    that of the leaf, written exactly as base64url without padding writes it.
/// 5. The chain validates against the trust anchors of `trust` at `now` ([`X509Resolver::validate`]: signatures,
///    validity periods, CA constraints, name constraints, key usage, a leaf that is neither a CA nor self-signed).
/// 6. The signature verifies with the key of the leaf, under the header's algorithm, by `verifier`. RS256 and PS256
///    need the `rsa` feature when `verifier` is identity-kit's `DefaultVerifier`.
/// 7. The Request Object is an authorization request whose `client_id` is `client_id`, prefix included (OpenID4VP 1.0,
///    Section 5.10.1), its `exp` is not past and its `nbf` not to come, as [`crate::Provider::validate_request`]
///    checks them. Both are optional: without `exp`, the Request Object never expires. Its `iss` is ignored
///    (OpenID4VP 1.0, Section 5).
/// 8. `x509_san_dns`: its `redirect_uri` or `response_uri` is an `https` URL (OpenID4VP 1.0, Section 5.2;
///    `http` too with [`X509Trust::allowing_plain_http`]) on the DNS name, and so is the other one when the Request
///    Object has both, unless `trust` lets this Client Identifier choose another
///    ([`X509Trust::with_any_redirect_uri_for`]). `x509_hash` puts no constraint on them. A Request Object with both is
///    not refused here, it is authenticated: refusing it (OpenID4VP 1.0, Section 8.2) is the caller's, which can send
///    the error response to a URI the certificate covers.
///
/// `client_metadata` is kept and `client_metadata_uri` dropped, so that no metadata is fetched from a URI the Request
/// Object names: "All Verifier metadata other than the public key MUST be obtained from the client_metadata parameter"
/// (OpenID4VP 1.0, Section 5.9.3).
pub fn verify_request_object(
    client_id: &str,
    request_object: &str,
    trust: &X509Trust,
    now: i64,
    accepted_algorithms: &[JwsAlgorithm],
    verifier: &dyn JwsVerifier,
) -> Result<(AuthorizationRequest<Object>, X509Client)> {
    let expected = ExpectedIdentifier::of(client_id)?;
    let jws = CompactJws::decode(request_object).context("The Request Object is not a JWS this Wallet verifies")?;
    ensure_typ(jws.header().typ.as_deref())?;
    let algorithm = jws.header().alg;
    ensure!(
        accepted_algorithms.contains(&algorithm),
        "A Request Object signed with {algorithm} is not accepted here."
    );
    let chain = x5c_chain(jws.header())?;
    // Looked at as it was sent: a `JwsHeader` no longer tells a member name twice, or `"crit": null`.
    ensure_no_critical_extension(request_object).context("The header of the Request Object is refused")?;
    let certificate =
        X509Certificate::from_der(&chain[0]).context("The leaf certificate of the Request Object is invalid")?;
    let identifier = expected.bind(&certificate)?;
    let key = trust
        .resolver
        .validate(&chain, now)
        .context("The certificate chain of the Request Object is not trusted")?;
    jws.verify(verifier, &key)
        .context("The Request Object is not signed with the key of its leaf certificate")?;

    ensure_no_duplicate_members(jws.payload()).context("The payload of the Request Object is malformed")?;
    // The claims are left out of the error: they are the verifier's request.
    let mut request: AuthorizationRequest<Object> = jws
        .claims()
        .map_err(|_| anyhow!("The Request Object is not an authorization request."))?;
    ensure!(request.body.client_id == client_id, "Client id mismatch.");
    ensure_valid_at(&request.body.rfc7519_claims, now)?;
    let client = X509Client {
        identifier,
        certificate,
        chain,
    };
    ensure_redirect_uris_allowed(&client, client_id, &request, trust)?;
    if let Some(extension) = request.body.extension.as_object_mut() {
        extension.remove("client_metadata_uri");
    }
    Ok((request, client))
}

/// Refuses a Client Identifier without the `x509_san_dns` or `x509_hash` prefix, or without a DNS name or a hash after
/// it, as [`verify_request_object`] does first: [`crate::Provider::validate_request_with_x509`] checks it before it
/// fetches a `request_uri`.
pub(crate) fn ensure_client_identifier(client_id: &str) -> Result<()> {
    ExpectedIdentifier::of(client_id).map(|_| ())
}

/// What the Client Identifier says the leaf certificate is.
enum ExpectedIdentifier<'a> {
    SanDns(&'a str),
    Hash(&'a str),
}

impl<'a> ExpectedIdentifier<'a> {
    fn of(client_id: &'a str) -> Result<Self> {
        if let Some(name) = client_id.strip_prefix(SAN_DNS_PREFIX) {
            ensure!(
                is_dns_name(name),
                "The Client Identifier is not a DNS name after its `x509_san_dns` prefix."
            );
            Ok(Self::SanDns(name))
        } else if let Some(hash) = client_id.strip_prefix(HASH_PREFIX) {
            // A SHA-256 hash is 43 characters of base64url without padding.
            ensure!(
                hash.len() == 43
                    && hash
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte)),
                "The Client Identifier is not a base64url-encoded SHA-256 hash after its `x509_hash` prefix."
            );
            Ok(Self::Hash(hash))
        } else {
            bail!("The Client Identifier has neither the `x509_san_dns` nor the `x509_hash` prefix.")
        }
    }

    /// The identifier `certificate` authenticates, or why it does not.
    fn bind(self, certificate: &X509Certificate) -> Result<X509ClientIdentifier> {
        match self {
            Self::SanDns(name) => {
                // `is_dns_name` already refused a name with `*`, so no wildcard SAN can equal it; the check stays as
                // defence in depth, should that syntax check ever loosen.
                ensure!(
                    certificate
                        .dns_names()
                        .iter()
                        .any(|dns_name| !dns_name.contains('*') && dns_name.eq_ignore_ascii_case(name)),
                    "The Client Identifier is not a DNS name of the leaf certificate of the Request Object."
                );
                Ok(X509ClientIdentifier::SanDns(name.to_ascii_lowercase()))
            }
            Self::Hash(hash) => {
                ensure!(
                    certificate.sha256_thumbprint() == hash,
                    "The Client Identifier is not the hash of the leaf certificate of the Request Object."
                );
                Ok(X509ClientIdentifier::Hash(hash.to_string()))
            }
        }
    }
}

/// Whether `name` is a DNS name in the preferred name syntax a `dNSName` has (RFC 5280, Section 4.2.1.6; RFC 1034,
/// Section 3.5, with RFC 1123, Section 2.1): dot-separated labels of letters, digits and hyphens, neither starting nor
/// ending with a hyphen, at most 63 characters each and 253 in all, without a trailing dot. A name whose last label is
/// all digits is an IPv4 address, not a DNS name. An internationalized name is written in its ASCII form
/// (`xn--...`).
fn is_dns_name(name: &str) -> bool {
    let label_is_valid = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    };
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(label_is_valid)
        && !name
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().all(|byte| byte.is_ascii_digit()))
}

/// The certificates of the `x5c` header, DER-encoded, leaf first.
fn x5c_chain(header: &identity_kit::jose::JwsHeader) -> Result<Vec<Vec<u8>>> {
    let x5c = header
        .additional
        .get("x5c")
        .ok_or_else(|| anyhow!("The Request Object has no `x5c` header; its client cannot be authenticated."))?;
    let certificates = x5c
        .as_array()
        .ok_or_else(|| anyhow!("The `x5c` header of the Request Object is not an array."))?;
    ensure!(
        !certificates.is_empty(),
        "The `x5c` header of the Request Object is empty."
    );
    ensure!(
        certificates.len() <= X509Resolver::MAX_CHAIN_LENGTH,
        "The `x5c` header of the Request Object has {} certificates, more than {}.",
        certificates.len(),
        X509Resolver::MAX_CHAIN_LENGTH
    );
    certificates
        .iter()
        .map(|certificate| {
            let certificate = certificate
                .as_str()
                .ok_or_else(|| anyhow!("A certificate of the `x5c` header is not a string."))?;
            ensure!(
                certificate.len() <= MAX_CERTIFICATE_LENGTH.div_ceil(3) * 4,
                "A certificate of the `x5c` header is longer than {MAX_CERTIFICATE_LENGTH} bytes."
            );
            let certificate = STANDARD
                .decode(certificate)
                .map_err(|_| anyhow!("A certificate of the `x5c` header is not base64-encoded."))?;
            ensure!(
                certificate.len() <= MAX_CERTIFICATE_LENGTH,
                "A certificate of the `x5c` header is longer than {MAX_CERTIFICATE_LENGTH} bytes."
            );
            Ok(certificate)
        })
        .collect()
}

/// Refuses a `redirect_uri` or `response_uri` of an `x509_san_dns` client that is not an `https` URL (or `http` with
/// [`X509Trust::allowing_plain_http`]), or is on another host than its DNS name unless `trust` lets that client choose
/// the host ([`X509Trust::with_any_redirect_uri_for`]): the scheme holds for every client. `request.body.uri` holds one
/// of them; when the Request Object has both, the other is left among the parameters, and is held to the same rule.
fn ensure_redirect_uris_allowed(
    client: &X509Client,
    client_id: &str,
    request: &AuthorizationRequest<Object>,
    trust: &X509Trust,
) -> Result<()> {
    let X509ClientIdentifier::SanDns(name) = &client.identifier else {
        return Ok(());
    };
    let any_host = trust.any_redirect_uri.iter().any(|trusted| trusted == client_id);
    let ensure_allowed = |uri: &url::Url, parameter: &str| {
        ensure!(
            uri.scheme() == "https" || (trust.plain_http && uri.scheme() == "http"),
            "The Request Object's {parameter} is not an `https` URL."
        );
        ensure!(
            any_host || matches!(uri.host(), Some(url::Host::Domain(host)) if host.eq_ignore_ascii_case(name)),
            "The host of the Request Object's {parameter} is not the Client Identifier's DNS name."
        );
        Ok(())
    };
    ensure_allowed(request.body.uri.uri(), "`redirect_uri` or `response_uri`")?;
    for parameter in ["redirect_uri", "response_uri"] {
        if let Some(value) = request.body.extension.get(parameter) {
            let uri = value
                .as_str()
                .and_then(|uri| url::Url::parse(uri).ok())
                .ok_or_else(|| anyhow!("The Request Object's `{parameter}` is not a URI."))?;
            ensure_allowed(&uri, &format!("`{parameter}`"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_names_are_in_the_preferred_name_syntax() {
        for name in [
            "verifier.example",
            "a.b-c.example",
            "localhost",
            "xn--bcher-kva.example",
            "Verifier.Example",
            "123.example",
            "example.123a",
        ] {
            assert!(is_dns_name(name), "{name}");
        }
        let long_label = format!("{}.example", "a".repeat(64));
        let long_name = format!("{}.example", vec!["a".repeat(63); 4].join("."));
        for name in [
            "",
            ".",
            "verifier.example.",
            ".verifier.example",
            "verifier..example",
            "*.example.com",
            "-verifier.example",
            "verifier-.example",
            "verifier_.example",
            "verifier.example:443",
            "verifier.example/path",
            "https://verifier.example",
            "192.0.2.1",
            "[2001:db8::1]",
            "2001:db8::1",
            "bücher.example",
            "verifier example",
            "did:web:verifier.example",
            long_label.as_str(),
            long_name.as_str(),
        ] {
            assert!(!is_dns_name(name), "{name}");
        }
    }

    #[test]
    fn client_identifiers_have_an_x509_prefix_and_its_syntax() {
        assert!(matches!(
            ExpectedIdentifier::of("x509_san_dns:verifier.example"),
            Ok(ExpectedIdentifier::SanDns("verifier.example"))
        ));
        let hash = "Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk";
        assert!(matches!(
            ExpectedIdentifier::of(&format!("x509_hash:{hash}")),
            Ok(ExpectedIdentifier::Hash(h)) if h == hash
        ));
        for client_id in [
            "verifier.example",
            "X509_SAN_DNS:verifier.example",
            "x509_san_dns:",
            "x509_san_dns:verifier.example.",
            "x509_san_dns:x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk",
            "decentralized_identifier:did:example:123",
            "did:example:123",
            "x509_hash:",
            // Padded, standard base64, too short, too long.
            "x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk=",
            "x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZsz+",
            "x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZsz/",
            "x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZsz",
            "x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszkA",
        ] {
            assert!(ExpectedIdentifier::of(client_id).is_err(), "{client_id}");
        }
    }

    #[test]
    fn x5c_is_an_array_of_base64_certificates() {
        let header = |x5c: serde_json::Value| -> identity_kit::jose::JwsHeader {
            serde_json::from_value(serde_json::json!({ "alg": "ES256", "x5c": x5c })).unwrap()
        };
        assert_eq!(
            x5c_chain(&header(serde_json::json!(["AAEC", "AwQ="]))).unwrap(),
            vec![vec![0, 1, 2], vec![3, 4]]
        );
        let too_many = serde_json::json!(vec!["AAEC"; X509Resolver::MAX_CHAIN_LENGTH + 1]);
        let too_long = serde_json::json!([STANDARD.encode(vec![0; MAX_CERTIFICATE_LENGTH + 1])]);
        for x5c in [
            serde_json::json!([]),
            serde_json::json!("AAEC"),
            serde_json::json!({ "0": "AAEC" }),
            serde_json::json!([1]),
            serde_json::json!([null]),
            serde_json::json!(["AAEC", ["AwQ="]]),
            // base64url, unpadded, with white space, not base64 at all.
            serde_json::json!(["-_8="]),
            serde_json::json!(["AwQ"]),
            serde_json::json!(["Aw Q="]),
            serde_json::json!(["AwQ=\n"]),
            serde_json::json!(["not base64!"]),
            too_many,
            too_long,
        ] {
            assert!(x5c_chain(&header(x5c.clone())).is_err(), "{x5c}");
        }
        let without: identity_kit::jose::JwsHeader =
            serde_json::from_value(serde_json::json!({ "alg": "ES256", "kid": "did:example:123#1" })).unwrap();
        assert!(x5c_chain(&without).is_err());

        let at_the_limit = serde_json::json!([STANDARD.encode(vec![0; MAX_CERTIFICATE_LENGTH])]);
        assert_eq!(
            x5c_chain(&header(at_the_limit)).unwrap()[0].len(),
            MAX_CERTIFICATE_LENGTH
        );
    }
}
