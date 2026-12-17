//! Request Objects of Verifiers with the `x509_san_dns` and `x509_hash` Client Identifier Prefixes (OpenID4VP 1.0,
//! Section 5.9.3), verified under `x5c` by `siopv2::x509::verify_request_object` against the test root CA of
//! `siopv2/tests/x509/`. The input is a Client Identifier, a line break and a compact JWS; without a line break, the
//! whole input is the JWS and the Client Identifier is the `client_id` its payload claims.
//!
//! Nothing panics, and an accepted Request Object is one its leaf certificate authenticates: the request names the
//! Client Identifier, the leaf is the first certificate of the chain, an `x509_san_dns` name is a non-wildcard DNS name
//! of the leaf and the host of the `redirect_uri` and the `response_uri`, an `x509_hash` hash is the leaf's. Letting the
//! client choose its `redirect_uri` never refuses what is accepted without.
#![no_main]

use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use libfuzzer_sys::fuzz_target;
use siopv2::x509::{X509ClientIdentifier, X509Resolver, X509Trust, has_x509_prefix, verify_request_object};

/// 2027-01-01T00:00:00Z, within the validity of the test certificates.
const NOW: i64 = 1_798_761_600;

static TRUST: LazyLock<X509Trust> = LazyLock::new(|| {
    X509Trust::new(
        X509Resolver::from_pem(include_str!("../../siopv2/tests/x509/root.pem")).expect("the test root CA reads"),
    )
});

/// The `client_id` the payload of `jws` claims, unverified.
fn claimed_client_id(jws: &str) -> Option<String> {
    let payload = URL_SAFE_NO_PAD.decode(jws.split('.').nth(1)?).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    claims.get("client_id")?.as_str().map(str::to_owned)
}

fn check(client_id: &str, request_object: &str) {
    let _ = has_x509_prefix(client_id);
    let trusting = TRUST.clone().with_any_redirect_uri_for([client_id]);
    let lenient = verify_request_object(client_id, request_object, &trusting, NOW);
    let Ok((request, client)) = verify_request_object(client_id, request_object, &TRUST, NOW) else {
        return;
    };
    assert!(
        lenient.is_ok(),
        "a trusted client identifier is refused where an untrusted one is not"
    );

    assert!(has_x509_prefix(client_id));
    assert_eq!(request.body.client_id, client_id);
    assert_eq!(client.certificate.der(), client.chain[0].as_slice());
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
                matches!(request.body.uri.uri().host(), Some(url::Host::Domain(host)) if host.eq_ignore_ascii_case(name)),
                "the response goes to the DNS name"
            );
            for parameter in ["redirect_uri", "response_uri"] {
                if let Some(value) = request.body.extension.get(parameter) {
                    let uri = url::Url::parse(value.as_str().expect("a URI")).expect("a URI");
                    assert!(
                        matches!(uri.host(), Some(url::Host::Domain(host)) if host.eq_ignore_ascii_case(name)),
                        "the other URI is on the DNS name too"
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
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    match input.split_once('\n') {
        Some((client_id, request_object)) => check(client_id, request_object),
        None => {
            if let Some(client_id) = claimed_client_id(input) {
                check(&client_id, input);
            }
        }
    }
});
