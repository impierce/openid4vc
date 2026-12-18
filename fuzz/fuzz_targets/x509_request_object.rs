//! Request Objects of Verifiers with the `x509_san_dns` and `x509_hash` Client Identifier Prefixes (OpenID4VP 1.0,
//! Section 5.9.3), verified under `x5c` by `siopv2::x509::verify_request_object` against the test root CA of
//! `siopv2/tests/x509/`. Two modes, chosen by the first byte:
//!
//! - `S`: the rest of the input is the payload of the Request Object, as bytes. The harness signs it with the key of
//!   `siopv2/tests/x509/leaf.pem` (`ES256`, `x5c` of the leaf and its intermediate), so that the fuzzer reaches the
//!   checks after the signature, which it cannot forge. The Client Identifier is the `client_id` the payload claims,
//!   or `x509_san_dns:verifier.example`.
//! - anything else: the input is a Client Identifier, a line break and a compact JWS; without a line break, the whole
//!   input is the JWS and the Client Identifier is the `client_id` its payload claims.
//!
//! Nothing panics, and an accepted Request Object is one its leaf certificate authenticates: the request names the
//! Client Identifier, the leaf is the first certificate of the chain, an `x509_san_dns` name is a non-wildcard DNS name
//! of the leaf and the host of the `redirect_uri` and the `response_uri`, both `https`, an `x509_hash` hash is the
//! leaf's, and the request has not expired and is valid already at the time of verification. Letting the client choose
//! its `redirect_uri` and allowing plain `http` never refuse what is accepted without. An accepted request parses back
//! from its JSON to the same request.
#![no_main]

use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use libfuzzer_sys::fuzz_target;
use oid4vc_core::authorization_request::{AuthorizationRequest, Object, RedirectOrResponseUri};
use oid4vc_core::jwt::{DefaultVerifier, JwsAlgorithm};
use p256::ecdsa::SigningKey;
use p256::ecdsa::signature::Signer as _;
use p256::pkcs8::DecodePrivateKey as _;
use siopv2::x509::{X509ClientIdentifier, X509Resolver, X509Trust, has_x509_prefix, verify_request_object};

/// 2027-01-01T00:00:00Z, within the validity of the test certificates.
const NOW: i64 = 1_798_761_600;
/// Every asymmetric algorithm, so that the checks behind the algorithm are reached.
const ACCEPTED: &[JwsAlgorithm] = &[
    JwsAlgorithm::EdDSA,
    JwsAlgorithm::ES256,
    JwsAlgorithm::ES384,
    JwsAlgorithm::ES256K,
    JwsAlgorithm::RS256,
    JwsAlgorithm::PS256,
    JwsAlgorithm::MlDsa44,
    JwsAlgorithm::MlDsa65,
    JwsAlgorithm::MlDsa87,
];

/// How far `nbf` may lie ahead of the Wallet's clock (`siopv2::provider::NOT_BEFORE_LEEWAY_SECONDS`).
const NOT_BEFORE_LEEWAY_SECONDS: i64 = 60;

/// The Client Identifier of a re-signed payload that claims none.
const CLIENT_ID: &str = "x509_san_dns:verifier.example";

static TRUST: LazyLock<X509Trust> = LazyLock::new(|| {
    X509Trust::new(
        X509Resolver::from_pem(include_str!("../../siopv2/tests/x509/root.pem")).expect("the test root CA reads"),
    )
});

/// The key of the test leaf, and the JOSE header of a Request Object it signs, encoded.
static LEAF: LazyLock<(SigningKey, String)> = LazyLock::new(|| {
    let key = SigningKey::from_pkcs8_pem(include_str!("../../siopv2/tests/x509/leaf.key")).expect("the leaf key reads");
    let x5c = [
        include_str!("../../siopv2/tests/x509/leaf.pem"),
        include_str!("../../siopv2/tests/x509/intermediate.pem"),
    ]
    .map(pem_base64);
    let header = serde_json::json!({ "alg": "ES256", "typ": "oauth-authz-req+jwt", "x5c": x5c });
    (key, URL_SAFE_NO_PAD.encode(header.to_string()))
});

/// The base64 body of the first PEM block of `pem`: the certificate as an `x5c` entry.
fn pem_base64(pem: &str) -> String {
    let body: String = pem
        .lines()
        .skip_while(|line| !line.starts_with("-----BEGIN"))
        .skip(1)
        .take_while(|line| !line.starts_with("-----END"))
        .collect();
    assert!(STANDARD.decode(&body).is_ok(), "a PEM certificate");
    body
}

/// A compact JWS of `payload`, signed with the key of the test leaf.
fn signed(payload: &[u8]) -> String {
    let (key, header) = &*LEAF;
    let signing_input = format!("{header}.{}", URL_SAFE_NO_PAD.encode(payload));
    let signature: p256::ecdsa::Signature = key.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

/// The `client_id` the payload `payload` claims, unverified.
fn claimed_client_id(payload: &[u8]) -> Option<String> {
    let claims: serde_json::Value = serde_json::from_slice(payload).ok()?;
    claims.get("client_id")?.as_str().map(str::to_owned)
}

/// The `client_id` the payload of `jws` claims, unverified.
fn claimed_client_id_of_jws(jws: &str) -> Option<String> {
    claimed_client_id(&URL_SAFE_NO_PAD.decode(jws.split('.').nth(1)?).ok()?)
}

/// Whether `uri` is an `https` URL on `name`.
fn is_https_on(uri: &url::Url, name: &str) -> bool {
    uri.scheme() == "https" && matches!(uri.host(), Some(url::Host::Domain(host)) if host.eq_ignore_ascii_case(name))
}

/// An accepted request serializes to JSON and parses back to the same request.
fn round_trip(request: &AuthorizationRequest<Object>) {
    let parse = |json: &str| -> AuthorizationRequest<Object> {
        serde_json::from_str(json).unwrap_or_else(|error| panic!("a serialized request parses: {json}: {error}"))
    };
    let json = serde_json::to_string(request).expect("an accepted request serializes");
    let again = parse(&json);
    if request.body.uri.uri().scheme() != "file" {
        assert_eq!(again, *request, "an accepted request parses back from its JSON: {json}");
        return;
    }
    // WHATWG URL parsing (`url`) is not idempotent for some `file:` URLs (see `authorization_request`), and
    // `request.body.uri` is the only URL of the request that is parsed: the extension keeps its `redirect_uri` and
    // `response_uri` as JSON strings. A `file:` URL there may change once, then stays as it is; the rest of the
    // request does not change, nor does the kind of URI (`redirect_uri` or `response_uri`).
    let reparsed = url::Url::parse(request.body.uri.uri().as_str()).expect("a parsed URL parses again");
    let mut expected = request.clone();
    expected.body.uri = match &request.body.uri {
        RedirectOrResponseUri::RedirectUri(_) => RedirectOrResponseUri::RedirectUri(reparsed),
        RedirectOrResponseUri::ResponseUri(_) => RedirectOrResponseUri::ResponseUri(reparsed),
    };
    assert_eq!(
        again, expected,
        "an accepted request parses back from its JSON but its URL: {json}"
    );
    let reserialized = serde_json::to_string(&again).expect("a parsed request serializes");
    assert_eq!(
        parse(&reserialized),
        again,
        "a reserialized request parses to the same request"
    );
}

fn check(client_id: &str, request_object: &str) {
    let _ = has_x509_prefix(client_id);
    let lenient = TRUST
        .clone()
        .with_any_redirect_uri_for([client_id])
        .allowing_plain_http();
    let lenient = verify_request_object(client_id, request_object, &lenient, NOW, ACCEPTED, &DefaultVerifier);
    let Ok((request, client)) =
        verify_request_object(client_id, request_object, &TRUST, NOW, ACCEPTED, &DefaultVerifier)
    else {
        // What only the lenient policy accepts (plain http, another host) round-trips all the same.
        if let Ok((request, _)) = &lenient {
            round_trip(request);
        }
        return;
    };
    assert!(
        lenient.is_ok(),
        "a trusted client identifier, or plain http, refuses what is accepted without"
    );

    assert!(has_x509_prefix(client_id));
    assert_eq!(request.body.client_id, client_id);
    assert_eq!(client.certificate.der(), client.chain[0].as_slice());
    round_trip(&request);
    let claims = &request.body.rfc7519_claims;
    assert!(claims.exp.is_none_or(|exp| exp > NOW), "an expired request is accepted");
    assert!(
        claims.nbf.is_none_or(|nbf| nbf <= NOW + NOT_BEFORE_LEEWAY_SECONDS),
        "a request not valid yet is accepted"
    );
    match &client.identifier {
        X509ClientIdentifier::SanDns(name) => {
            let written = client_id.strip_prefix("x509_san_dns:").expect("an x509_san_dns client");
            assert_eq!(*name, written.to_ascii_lowercase());
            assert!(
                client
                    .certificate
                    .dns_names()
                    .iter()
                    .any(|dns_name| !dns_name.contains('*') && dns_name.eq_ignore_ascii_case(name)),
                "the DNS name is the leaf's"
            );
            assert!(
                is_https_on(request.body.uri.uri(), name),
                "the response goes to the DNS name over https"
            );
            for parameter in ["redirect_uri", "response_uri"] {
                if let Some(value) = request.body.extension.get(parameter) {
                    let uri = url::Url::parse(value.as_str().expect("a URI")).expect("a URI");
                    assert!(
                        is_https_on(&uri, name),
                        "the other URI is on the DNS name over https too"
                    );
                }
            }
        }
        X509ClientIdentifier::Hash(hash) => {
            assert_eq!(client_id, format!("x509_hash:{hash}"));
            assert_eq!(client.certificate.sha256_thumbprint(), *hash);
        }
        _ => {}
    }
}

fuzz_target!(|data: &[u8]| {
    if let Some(payload) = data.strip_prefix(b"S") {
        let client_id = claimed_client_id(payload).unwrap_or_else(|| CLIENT_ID.to_string());
        check(&client_id, &signed(payload));
        return;
    }
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    match input.split_once('\n') {
        Some((client_id, request_object)) => check(client_id, request_object),
        None => {
            if let Some(client_id) = claimed_client_id_of_jws(input) {
                check(&client_id, input);
            }
        }
    }
});
