//! Request Objects of Verifiers with the `x509_san_dns` and `x509_hash` Client Identifier Prefixes (OpenID4VP 1.0,
//! Section 5.9.3), verified under `x5c` against the certificates of `tests/x509/`, which `tests/x509/generate.sh`
//! makes with OpenSSL: a root CA as trust anchor, an intermediate CA under it and leaves under that.
#![allow(
    clippy::unwrap_used,
    reason = "a test may panic; `allow-unwrap-in-tests` misses the helpers outside `#[test]` functions"
)]

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ed25519_dalek::Signer as _;
use oid4vc_core::{
    authentication::subject::SigningSubject,
    authorization_request::{AuthorizationRequest, Object},
    jwt::{DefaultVerifier, JwsAlgorithm},
    test_utils::{TEST_KEYPAIR, TestSubject, WithVerifier},
};
use p256::pkcs8::DecodePrivateKey as _;
use serde_json::{Value, json};
use siopv2::{
    Provider,
    x509::{X509Certificate, X509Client, X509ClientIdentifier, X509Resolver, X509Trust, verify_request_object},
};
use std::sync::Arc;

/// 2027-01-01T00:00:00Z: the leaves are valid from 2025 to 2124.
const NOW: i64 = 1_798_761_600;
/// The algorithms a Request Object is taken under here: those of the test certificates and those refused for another
/// reason than not being taken.
const ACCEPTED: &[JwsAlgorithm] = &[
    JwsAlgorithm::EdDSA,
    JwsAlgorithm::ES256,
    JwsAlgorithm::ES384,
    JwsAlgorithm::RS256,
    JwsAlgorithm::ES256K,
];
const CLIENT_ID: &str = "x509_san_dns:verifier.example";
const RESPONSE_URI: &str = "https://verifier.example/post";

fn read(file: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/x509/{file}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// The DER of the first PEM block of `pem`.
fn pem_der(pem: &str) -> Vec<u8> {
    let body: String = pem
        .lines()
        .skip_while(|line| !line.starts_with("-----BEGIN"))
        .skip(1)
        .take_while(|line| !line.starts_with("-----END"))
        .collect();
    STANDARD.decode(body).unwrap()
}

/// The DER of the certificate `name`.
fn der(name: &str) -> Vec<u8> {
    pem_der(&read(&format!("{name}.pem")))
}

fn certificate(name: &str) -> X509Certificate {
    X509Certificate::from_der(&der(name)).unwrap()
}

/// The `x509_hash` Client Identifier of the certificate `name`.
fn hash_client_id(name: &str) -> String {
    format!("x509_hash:{}", certificate(name).sha256_thumbprint())
}

/// Trusts the test root CA.
fn trust() -> X509Trust {
    X509Trust::new(X509Resolver::from_pem(&read("root.pem")).unwrap())
}

enum Key {
    P256(p256::ecdsa::SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
}

impl Key {
    /// The private key of the leaf `name`.
    fn of(name: &str) -> Self {
        let der = pem_der(&read(&format!("{name}.key")));
        match p256::ecdsa::SigningKey::from_pkcs8_der(&der) {
            Ok(key) => Key::P256(key),
            // An Ed25519 PKCS #8 key of RFC 8410 ends with its 32-byte seed.
            Err(_) => Key::Ed25519(ed25519_dalek::SigningKey::from_bytes(
                der[der.len() - 32..].try_into().unwrap(),
            )),
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Key::P256(key) => {
                let signature: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(key, message);
                signature.to_bytes().to_vec()
            }
            Key::Ed25519(key) => key.sign(message).to_bytes().to_vec(),
        }
    }
}

/// A compact JWS of `header` and `claims`, signed with `sign`.
fn jws_with(header: &Value, claims: &Value, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> String {
    jws_of_text(&header.to_string(), &claims.to_string(), sign)
}

/// A compact JWS of `header` and `claims` as they are written, which a [`Value`] cannot hold when a member name is in
/// it twice.
fn jws_of_text(header: &str, claims: &str, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> String {
    let signing_input = format!("{}.{}", URL_SAFE_NO_PAD.encode(header), URL_SAFE_NO_PAD.encode(claims));
    let signature = sign(signing_input.as_bytes());
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn jws(header: &Value, claims: &Value, key: &Key) -> String {
    jws_with(header, claims, |message| key.sign(message))
}

/// The `x5c` of the certificates `names`, leaf first.
fn x5c(names: &[&str]) -> Value {
    json!(names.iter().map(|name| STANDARD.encode(der(name))).collect::<Vec<_>>())
}

/// A Request Object header with `alg` and the chain `names`.
fn header(alg: &str, names: &[&str]) -> Value {
    json!({ "alg": alg, "typ": "oauth-authz-req+jwt", "x5c": x5c(names) })
}

/// An OID4VP request of `client_id` with Response Mode `direct_post` to `response_uri`.
fn claims(client_id: &str, response_uri: &str) -> Value {
    json!({
        "client_id": client_id,
        "response_type": "vp_token",
        "response_mode": "direct_post",
        "response_uri": response_uri,
        "nonce": "n-0S6_WzA2Mj",
        "state": "eyJhb...6-sVA",
        "dcql_query": { "credentials": [{ "id": "pid", "format": "dc+sd-jwt", "meta": { "vct_values": ["urn:eudi:pid:1"] } }] },
        "client_metadata": {
            "vp_formats_supported": { "dc+sd-jwt": { "sd-jwt_alg_values": ["ES256"], "kb-jwt_alg_values": ["ES256"] } }
        }
    })
}

/// A Request Object of `client_id`, signed with the key of `leaf` and carrying `leaf` and the intermediate CA.
fn signed_by(client_id: &str, leaf: &str) -> String {
    jws(
        &header("ES256", &[leaf, "intermediate"]),
        &claims(client_id, RESPONSE_URI),
        &Key::of(leaf),
    )
}

fn verify(client_id: &str, request_object: &str) -> anyhow::Result<(AuthorizationRequest<Object>, X509Client)> {
    verify_request_object(client_id, request_object, &trust(), NOW, ACCEPTED, &DefaultVerifier)
}

/// Asserts that the Request Object of `client_id` is refused, with an error that contains `expected`.
#[track_caller]
fn assert_refused(client_id: &str, request_object: &str, expected: &str) {
    match verify(client_id, request_object) {
        Ok(_) => panic!("accepted, expected an error containing {expected:?}"),
        Err(error) => {
            let error = format!("{error:#}");
            assert!(error.contains(expected), "{error}");
        }
    }
}

fn encoded(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

fn by_value(client_id: &str, request_object: &str) -> String {
    format!(
        "openid4vp://?client_id={}&request={}",
        encoded(client_id),
        encoded(request_object)
    )
}

fn provider() -> Provider {
    let subject = TestSubject::new("did:test:123".to_string(), "did:test:123#key_id".to_string()).unwrap();
    // The provider signs with EdDSA and takes Request Objects under the algorithms of the test certificates.
    Provider::new(Arc::new(subject), vec!["did:test"], vec![JwsAlgorithm::EdDSA])
        .unwrap()
        .with_request_object_algorithms(vec![JwsAlgorithm::ES256, JwsAlgorithm::EdDSA])
}

// Accepted.

#[test]
fn no_metadata_is_taken_from_a_client_metadata_uri() {
    let mut claims = claims(CLIENT_ID, RESPONSE_URI);
    claims["client_metadata_uri"] = json!("https://verifier.example/metadata");
    let request_object = jws(&header("ES256", &["leaf", "intermediate"]), &claims, &Key::of("leaf"));

    let (request, _) = verify(CLIENT_ID, &request_object).unwrap();

    assert!(request.body.extension.get("client_metadata_uri").is_none());
    assert_eq!(request.body.extension["client_metadata"], claims["client_metadata"]);
}

#[test]
fn an_x509_san_dns_request_object_is_verified_with_the_key_of_its_leaf() {
    let (request, client) = verify(CLIENT_ID, &signed_by(CLIENT_ID, "leaf")).unwrap();

    assert_eq!(request.body.client_id, CLIENT_ID);
    assert_eq!(request.body.uri.uri().as_str(), RESPONSE_URI);
    assert_eq!(request.body.extension["nonce"], "n-0S6_WzA2Mj");
    // "All Verifier metadata other than the public key MUST be obtained from the client_metadata parameter."
    assert_eq!(
        request.body.extension["client_metadata"],
        claims(CLIENT_ID, RESPONSE_URI)["client_metadata"]
    );
    assert_eq!(
        client.identifier,
        X509ClientIdentifier::SanDns("verifier.example".to_string())
    );
    assert_eq!(client.certificate, certificate("leaf"));
    assert_eq!(client.chain, vec![der("leaf"), der("intermediate")]);
}

/// The example payload of a Request Object of OpenID4VP 1.0, Section 5.10.1, verbatim but for `dcql_query`, which the
/// example elides (`{...}`) and which is a minimal query here.
fn section_5_10_1_example() -> Value {
    json!({
      "client_id": "x509_san_dns:client.example.org",
      "response_uri": "https://client.example.org/post",
      "response_type": "vp_token",
      "response_mode": "direct_post",
      "dcql_query": { "credentials": [{ "id": "pid", "format": "dc+sd-jwt", "meta": { "vct_values": ["urn:eudi:pid:1"] } }] },
      "nonce": "n-0S6_WzA2Mj",
      "wallet_nonce": "qPmxiNFCR3QTm19POc8u",
      "state" : "eyJhb...6-sVA"
    })
}

#[test]
fn the_request_object_example_of_section_5_10_1_is_verified() {
    // OpenID4VP 1.0, Section 5.10.1.
    let example = section_5_10_1_example();
    let client_id = "x509_san_dns:client.example.org";
    let request_object = jws(
        &header("ES256", &["leaf-client-example-org", "intermediate"]),
        &example,
        &Key::of("leaf-client-example-org"),
    );

    let (request, client) = verify(client_id, &request_object).unwrap();

    assert_eq!(request.body.client_id, client_id);
    assert_eq!(request.body.uri.uri().as_str(), "https://client.example.org/post");
    assert_eq!(request.body.state.as_deref(), Some("eyJhb...6-sVA"));
    assert_eq!(request.body.extension["wallet_nonce"], "qPmxiNFCR3QTm19POc8u");
    assert_eq!(
        client.identifier,
        X509ClientIdentifier::SanDns("client.example.org".to_string())
    );
    // The request as the Wallet uses it is the example.
    assert_eq!(serde_json::to_value(&request.body).unwrap(), example);
}

#[test]
fn any_dns_name_of_the_leaf_identifies_the_client() {
    let client_id = "x509_san_dns:alt.example";
    let request_object = jws(
        &header("ES256", &["leaf", "intermediate"]),
        &claims(client_id, "https://alt.example/post"),
        &Key::of("leaf"),
    );

    let (_, client) = verify(client_id, &request_object).unwrap();

    assert_eq!(
        client.identifier,
        X509ClientIdentifier::SanDns("alt.example".to_string())
    );
}

#[test]
fn an_x509_hash_request_object_is_verified_with_the_key_of_its_leaf() {
    let client_id = hash_client_id("leaf");
    // `x509_hash` puts no constraint on the host of the `response_uri`.
    let request_object = jws(
        &header("ES256", &["leaf", "intermediate"]),
        &claims(&client_id, "https://elsewhere.example/post"),
        &Key::of("leaf"),
    );

    let (request, client) = verify(&client_id, &request_object).unwrap();

    assert_eq!(request.body.client_id, client_id);
    assert_eq!(
        client.identifier,
        X509ClientIdentifier::Hash(certificate("leaf").sha256_thumbprint())
    );
    assert_eq!(client.chain, vec![der("leaf"), der("intermediate")]);
}

#[test]
fn a_leaf_issued_by_the_trust_anchor_needs_no_intermediate() {
    let request_object = jws(
        &header("ES256", &["leaf-direct"]),
        &claims(CLIENT_ID, RESPONSE_URI),
        &Key::of("leaf-direct"),
    );
    assert!(verify(CLIENT_ID, &request_object).is_ok());

    // A trust anchor in the chain adds nothing, and takes nothing away.
    let request_object = jws(
        &header("ES256", &["leaf", "intermediate", "root"]),
        &claims(CLIENT_ID, RESPONSE_URI),
        &Key::of("leaf"),
    );
    assert!(verify(CLIENT_ID, &request_object).is_ok());
}

#[test]
fn an_ed25519_leaf_signs_with_eddsa() {
    let request_object = jws(
        &header("EdDSA", &["leaf-ed25519", "intermediate"]),
        &claims(CLIENT_ID, RESPONSE_URI),
        &Key::of("leaf-ed25519"),
    );
    assert!(verify(CLIENT_ID, &request_object).is_ok());
}

#[test]
fn dns_names_compare_case_insensitively_and_are_returned_in_lower_case() {
    let client_id = "x509_san_dns:VERIFIER.example";
    let request_object = jws(
        &header("ES256", &["leaf", "intermediate"]),
        &claims(client_id, "https://Verifier.Example/post"),
        &Key::of("leaf"),
    );
    let (_, client) = verify(client_id, &request_object).unwrap();
    assert_eq!(
        client.identifier,
        X509ClientIdentifier::SanDns("verifier.example".to_string())
    );

    // `Verifier.Example` in the certificate.
    let (_, client) = verify(CLIENT_ID, &signed_by(CLIENT_ID, "leaf-uppercase")).unwrap();
    assert_eq!(
        client.identifier,
        X509ClientIdentifier::SanDns("verifier.example".to_string())
    );
}

#[test]
fn a_redirect_uri_on_the_dns_name_is_accepted() {
    let mut claims = claims(CLIENT_ID, RESPONSE_URI);
    let claims = claims.as_object_mut().unwrap();
    claims.remove("response_uri");
    claims.insert("response_mode".to_string(), json!("fragment"));
    claims.insert("redirect_uri".to_string(), json!("https://verifier.example/cb"));
    let request_object = jws(
        &header("ES256", &["leaf", "intermediate"]),
        &Value::Object(claims.clone()),
        &Key::of("leaf"),
    );

    let (request, _) = verify(CLIENT_ID, &request_object).unwrap();

    assert_eq!(request.body.uri.uri().as_str(), "https://verifier.example/cb");
}

#[test]
fn the_fqdn_of_the_response_uri_is_compared_whatever_its_port_and_path() {
    for response_uri in [
        "https://verifier.example:8443/post",
        "https://verifier.example",
        "https://VERIFIER.EXAMPLE/a/b?c=d",
    ] {
        let request_object = jws(
            &header("ES256", &["leaf", "intermediate"]),
            &claims(CLIENT_ID, response_uri),
            &Key::of("leaf"),
        );
        assert!(verify(CLIENT_ID, &request_object).is_ok(), "{response_uri}");
    }
}

#[test]
fn a_trusted_client_identifier_may_choose_its_response_uri() {
    let request_object = jws(
        &header("ES256", &["leaf", "intermediate"]),
        &claims(CLIENT_ID, "https://elsewhere.example/post"),
        &Key::of("leaf"),
    );
    let trusting = trust().with_any_redirect_uri_for([CLIENT_ID]);

    assert!(verify_request_object(CLIENT_ID, &request_object, &trusting, NOW, ACCEPTED, &DefaultVerifier).is_ok());

    // Only the Client Identifiers listed, as written.
    for listed in [
        "x509_san_dns:alt.example",
        "verifier.example",
        "x509_san_dns:VERIFIER.example",
    ] {
        let trusting = trust().with_any_redirect_uri_for([listed]);
        assert!(
            verify_request_object(CLIENT_ID, &request_object, &trusting, NOW, ACCEPTED, &DefaultVerifier).is_err(),
            "{listed}"
        );
    }
}

#[test]
fn a_trusted_client_identifier_chooses_the_host_of_its_response_uri_not_its_scheme() {
    let trusting = trust().with_any_redirect_uri_for([CLIENT_ID]);
    for claims in [
        claims(CLIENT_ID, "http://elsewhere.example/post"),
        claims_with_both(CLIENT_ID, "https://elsewhere.example/a", "http://elsewhere.example/b"),
    ] {
        let request_object = jws(&header("ES256", &["leaf", "intermediate"]), &claims, &Key::of("leaf"));
        let error =
            verify_request_object(CLIENT_ID, &request_object, &trusting, NOW, ACCEPTED, &DefaultVerifier).unwrap_err();
        assert!(
            format!("{error:#}").contains("is not an `https` URL"),
            "{claims}: {error:#}"
        );
        let plain = trusting.clone().allowing_plain_http();
        verify_request_object(CLIENT_ID, &request_object, &plain, NOW, ACCEPTED, &DefaultVerifier).unwrap();
    }
}

#[test]
fn a_leaf_within_the_name_constraints_of_its_issuer_is_accepted() {
    let client_id = "x509_san_dns:api.allowed.example";
    let request_object = jws(
        &header("ES256", &["leaf-inside-constraints", "constrained-intermediate"]),
        &claims(client_id, "https://api.allowed.example/post"),
        &Key::of("leaf-inside-constraints"),
    );
    assert!(verify(client_id, &request_object).is_ok());
}

#[test]
fn a_request_object_valid_now_is_accepted_whatever_its_iss() {
    // OpenID4VP 1.0, Section 5: "if it is present, the Wallet MUST ignore it".
    for iss in [
        "https://attacker.example",
        "x509_san_dns:attacker.example",
        "did:example:attacker",
    ] {
        let mut claims = claims(CLIENT_ID, RESPONSE_URI);
        claims["iss"] = json!(iss);
        claims["exp"] = json!(NOW + 60);
        claims["nbf"] = json!(NOW + 30);
        let request_object = jws(&header("ES256", &["leaf", "intermediate"]), &claims, &Key::of("leaf"));
        assert!(verify(CLIENT_ID, &request_object).is_ok(), "{iss}");
    }
}

#[test]
fn a_kid_next_to_x5c_is_not_looked_at() {
    let mut header = header("ES256", &["leaf", "intermediate"]);
    header["kid"] = json!("did:example:attacker#key-1");
    let request_object = jws(&header, &claims(CLIENT_ID, RESPONSE_URI), &Key::of("leaf"));
    assert!(verify(CLIENT_ID, &request_object).is_ok());
}

// Through the provider.

#[tokio::test]
async fn the_provider_verifies_a_request_object_by_value() {
    for (client_id, response_uri) in [
        (CLIENT_ID.to_string(), RESPONSE_URI),
        (hash_client_id("leaf"), "https://elsewhere.example/post"),
    ] {
        let request_object = jws(
            &header("ES256", &["leaf", "intermediate"]),
            &claims(&client_id, response_uri),
            &Key::of("leaf"),
        );

        let (request, client) = provider()
            .validate_request_with_x509(by_value(&client_id, &request_object), &trust())
            .await
            .unwrap();

        assert_eq!(request.body.client_id, client_id);
        assert_eq!(client.certificate, certificate("leaf"));
    }
}

/// The provider takes the Request Object of an X.509 client only under an algorithm it takes Request Objects under, as
/// for any other client, and verifies its signature with the verifier of its subject.
#[tokio::test]
async fn the_provider_takes_a_request_object_under_its_algorithms_and_verifies_it_with_its_subject() {
    let request = by_value(CLIENT_ID, &signed_by(CLIENT_ID, "leaf"));
    let subject = || TestSubject::new("did:test:123".to_string(), "did:test:123#key_id".to_string()).unwrap();

    // Signing with EdDSA, the provider takes Request Objects under EdDSA unless told otherwise.
    let eddsa_only = Provider::new(Arc::new(subject()), vec!["did:test"], vec![JwsAlgorithm::EdDSA]).unwrap();
    let error = eddsa_only
        .validate_request_with_x509(request.clone(), &trust())
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("signed with ES256 is not accepted here"),
        "{error:#}"
    );

    let wallet = Arc::new(WithVerifier::new(subject()));
    let provider = Provider::new(wallet.clone(), vec!["did:test"], vec![JwsAlgorithm::EdDSA])
        .unwrap()
        .with_request_object_algorithms(vec![JwsAlgorithm::ES256]);
    provider.validate_request_with_x509(request, &trust()).await.unwrap();
    assert_eq!(wallet.verifier.count(), 1);
}

#[tokio::test]
async fn the_provider_takes_a_request_object_signed_with_one_of_its_request_object_algorithms() {
    let request_object = jws(
        &header("ES256", &["leaf", "intermediate"]),
        &claims(CLIENT_ID, RESPONSE_URI),
        &Key::of("leaf"),
    );
    let subject: SigningSubject =
        Arc::new(TestSubject::new("did:test:123".to_string(), "did:test:123#key_id".to_string()).unwrap());
    let provider = |supported: Vec<JwsAlgorithm>| Provider::new(subject.clone(), vec!["did:test"], supported).unwrap();

    for provider in [
        provider(vec![JwsAlgorithm::EdDSA]),
        provider(vec![]),
        provider(vec![JwsAlgorithm::ES256]).with_request_object_algorithms(vec![JwsAlgorithm::EdDSA]),
    ] {
        let error = provider
            .validate_request_with_x509(by_value(CLIENT_ID, &request_object), &trust())
            .await
            .unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            "A Request Object signed with ES256 is not accepted here."
        );
    }

    // The controls: taken, the same Request Object is valid.
    for provider in [
        provider(vec![JwsAlgorithm::ES256]),
        provider(vec![JwsAlgorithm::EdDSA]).with_request_object_algorithms(vec![JwsAlgorithm::ES256]),
    ] {
        provider
            .validate_request_with_x509(by_value(CLIENT_ID, &request_object), &trust())
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn the_provider_verifies_a_request_object_by_reference() {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };
    for (client_id, response_uri) in [
        (CLIENT_ID.to_string(), RESPONSE_URI),
        (hash_client_id("leaf"), "https://elsewhere.example/post"),
    ] {
        let request_object = jws(
            &header("ES256", &["leaf", "intermediate"]),
            &claims(&client_id, response_uri),
            &Key::of("leaf"),
        );
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/request"))
            .respond_with(ResponseTemplate::new(200).set_body_string(request_object))
            .expect(1)
            .mount(&mock_server)
            .await;
        let request = format!(
            "openid4vp://?client_id={}&request_uri={}",
            encoded(&client_id),
            encoded(&format!("{}/request", mock_server.uri()))
        );

        let (request, client) = provider()
            .with_http_client(reqwest::Client::new())
            .validate_request_with_x509(request, &trust())
            .await
            .unwrap();

        assert_eq!(request.body.client_id, client_id);
        assert_eq!(client.chain, vec![der("leaf"), der("intermediate")]);
    }
}

#[tokio::test]
async fn a_request_object_is_taken_only_from_a_successful_response() {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };
    let request_object = signed_by(CLIENT_ID, "leaf");
    for (status, accepted) in [(200, true), (404, false), (403, false)] {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/request"))
            .respond_with(ResponseTemplate::new(status).set_body_string(request_object.clone()))
            .expect(1)
            .mount(&mock_server)
            .await;
        let request_uri = format!("{}/request", mock_server.uri());
        let request = format!(
            "openid4vp://?client_id={}&request_uri={}",
            encoded(CLIENT_ID),
            encoded(&request_uri)
        );

        let result = provider()
            .with_http_client(reqwest::Client::new())
            .validate_request_with_x509(request, &trust())
            .await;

        if accepted {
            result.unwrap();
        } else {
            let error = format!("{:#}", result.unwrap_err());
            assert!(error.contains(&status.to_string()), "{error}");
            assert!(!error.contains(&request_uri), "{error}");
        }
    }
}

#[tokio::test]
async fn parameters_repeated_outside_the_request_object_are_ignored() {
    let request = format!(
        "{}&response_type=vp_token&response_mode=direct_post&response_uri={}&nonce=open&state=open",
        by_value(CLIENT_ID, &signed_by(CLIENT_ID, "leaf")),
        encoded("https://attacker.example/post")
    );
    let (request, _) = provider().validate_request_with_x509(request, &trust()).await.unwrap();
    assert_eq!(request.body.uri.uri().as_str(), RESPONSE_URI);
    assert_eq!(request.body.extension["nonce"], "n-0S6_WzA2Mj");

    // A Request Object that sends the response elsewhere is refused, whatever is repeated outside it.
    let request_object = jws(
        &header("ES256", &["leaf", "intermediate"]),
        &claims(CLIENT_ID, "https://attacker.example/post"),
        &Key::of("leaf"),
    );
    let request = format!(
        "{}&response_uri={}",
        by_value(CLIENT_ID, &request_object),
        encoded(RESPONSE_URI)
    );
    let error = provider()
        .validate_request_with_x509(request, &trust())
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("`response_uri`"), "{error}");
}

#[tokio::test]
async fn validate_request_refuses_x509_clients() {
    // Signed with the key of the leaf: `validate_request` verifies with the key a `kid` names, which is none here.
    let request_object = signed_by(CLIENT_ID, "leaf");
    for request in [
        by_value(CLIENT_ID, &request_object),
        by_value(&hash_client_id("leaf"), &request_object),
    ] {
        let error = provider().validate_request(request).await.unwrap_err().to_string();
        assert!(error.contains("validate_request_with_x509"), "{error}");
    }
}

// Refused: no signature, or one the certificate does not authenticate.

/// A request of `client_id` with its parameters in the open.
fn unsigned(client_id: &str) -> String {
    format!(
        "openid4vp://?client_id={}&response_type=vp_token&response_mode=direct_post&response_uri={}&nonce=n\
         &dcql_query={}",
        encoded(client_id),
        encoded(RESPONSE_URI),
        encoded(r#"{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:eudi:pid:1"]}}]}"#)
    )
}

#[tokio::test]
async fn an_unsigned_request_of_an_x509_client_is_refused() {
    for client_id in [CLIENT_ID.to_string(), hash_client_id("leaf")] {
        assert!(unsigned(&client_id).parse::<AuthorizationRequest<Object>>().is_ok());

        let error = provider()
            .validate_request_with_x509(unsigned(&client_id), &trust())
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("no Request Object"), "{error}");

        // Nor does `validate_request` accept it, as it did before X.509 clients were verified.
        let error = provider()
            .validate_request(unsigned(&client_id))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("validate_request_with_x509"), "{error}");
    }
}

#[tokio::test]
async fn another_prefix_is_refused_by_validate_request_with_x509() {
    for client_id in [
        "did:test:123",
        "decentralized_identifier:did:test:123",
        "verifier.example",
        "https://verifier.example",
        "redirect_uri:https://verifier.example/post",
        "openid_federation:https://verifier.example",
        "verifier_attestation:verifier.example",
        "X509_SAN_DNS:verifier.example",
    ] {
        let request_object = jws(
            &header("ES256", &["leaf", "intermediate"]),
            &claims(client_id, RESPONSE_URI),
            &Key::of("leaf"),
        );
        let error = provider()
            .validate_request_with_x509(by_value(client_id, &request_object), &trust())
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("neither the `x509_san_dns` nor the `x509_hash` prefix"),
            "{client_id}: {error}"
        );
    }
}

#[tokio::test]
async fn a_did_signed_request_object_is_refused_under_an_x509_prefix() {
    // Signed with the key of `did:test:123`, which the provider's subject resolves: the DID path would accept it.
    let header = json!({ "alg": "EdDSA", "typ": "oauth-authz-req+jwt", "kid": "did:test:123#key_id" });
    for (client_id, expected) in [
        (CLIENT_ID.to_string(), "no `x5c` header"),
        (hash_client_id("leaf"), "no `x5c` header"),
        // A DID after the prefix is no DNS name (impierce/openid4vc#255).
        ("x509_san_dns:did:test:123".to_string(), "not a DNS name after"),
    ] {
        let request_object = jws_with(&header, &claims(&client_id, RESPONSE_URI), |message| {
            TEST_KEYPAIR.sign(message).to_bytes().to_vec()
        });

        let error = provider()
            .validate_request_with_x509(by_value(&client_id, &request_object), &trust())
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains(expected), "{client_id}: {error}");

        let error = provider()
            .validate_request(by_value(&client_id, &request_object))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("not authenticated by the key the `kid` names"),
            "{client_id}: {error}"
        );
    }
}

#[tokio::test]
async fn a_kid_of_a_did_next_to_x5c_does_not_fall_back_to_the_did() {
    // The key of `did:test:123` signs; the leaf's is in `x5c`.
    let mut header = header("EdDSA", &["leaf", "intermediate"]);
    header["kid"] = json!("did:test:123#key_id");
    let request_object = jws_with(&header, &claims(CLIENT_ID, RESPONSE_URI), |message| {
        TEST_KEYPAIR.sign(message).to_bytes().to_vec()
    });

    let error = provider()
        .validate_request_with_x509(by_value(CLIENT_ID, &request_object), &trust())
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("not signed with the key of its leaf"),
        "{error:#}"
    );
}

#[test]
fn a_request_object_signed_with_another_key_than_the_leafs_is_refused() {
    let request_object = jws(
        &header("ES256", &["leaf", "intermediate"]),
        &claims(CLIENT_ID, RESPONSE_URI),
        &Key::of("leaf-direct"),
    );
    assert_refused(CLIENT_ID, &request_object, "not signed with the key of its leaf");

    // A signature of other claims.
    let genuine = signed_by(CLIENT_ID, "leaf");
    let (_, signature) = genuine.rsplit_once('.').unwrap();
    let forged = jws(
        &header("ES256", &["leaf", "intermediate"]),
        &claims(CLIENT_ID, "https://verifier.example/other"),
        &Key::of("leaf"),
    );
    let (forged, _) = forged.rsplit_once('.').unwrap();
    assert_refused(
        CLIENT_ID,
        &format!("{forged}.{signature}"),
        "not signed with the key of its leaf",
    );
}

#[test]
fn a_request_object_under_an_algorithm_not_accepted_is_refused() {
    let request_object = signed_by(CLIENT_ID, "leaf");
    let error = verify_request_object(
        CLIENT_ID,
        &request_object,
        &trust(),
        NOW,
        &[JwsAlgorithm::EdDSA],
        &DefaultVerifier,
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("signed with ES256 is not accepted here"),
        "{error:#}"
    );
}

#[test]
fn an_algorithm_that_does_not_fit_the_leaf_key_is_refused() {
    let claims = claims(CLIENT_ID, RESPONSE_URI);
    // `none` and `HS256` (here with the leaf's key as if it were a secret) are no algorithm a certificate signs with;
    // `ES384`, `RS256` and `ES256K` do not fit a P-256 key, or are not verified here.
    for (alg, expected) in [
        ("none", "not a JWS this Wallet verifies"),
        ("HS256", "not a JWS this Wallet verifies"),
        ("ES384", "not signed with the key of its leaf"),
        ("RS256", "not signed with the key of its leaf"),
        ("ES256K", "not signed with the key of its leaf"),
    ] {
        let request_object = jws_with(&header(alg, &["leaf", "intermediate"]), &claims, |message| {
            if alg == "none" {
                Vec::new()
            } else {
                Key::of("leaf").sign(message)
            }
        });
        assert_refused(CLIENT_ID, &request_object, expected);
    }
    // The algorithm of the other key type, signed with the leaf's key.
    let request_object = jws(&header("EdDSA", &["leaf", "intermediate"]), &claims, &Key::of("leaf"));
    assert_refused(CLIENT_ID, &request_object, "not signed with the key of its leaf");
    let request_object = jws(
        &header("ES256", &["leaf-ed25519", "intermediate"]),
        &claims,
        &Key::of("leaf-ed25519"),
    );
    assert_refused(CLIENT_ID, &request_object, "not signed with the key of its leaf");
}

#[test]
fn a_critical_header_is_refused() {
    let mut header = header("ES256", &["leaf", "intermediate"]);
    header["crit"] = json!(["x5c"]);
    let request_object = jws(&header, &claims(CLIENT_ID, RESPONSE_URI), &Key::of("leaf"));
    assert_refused(CLIENT_ID, &request_object, "not a JWS this Wallet verifies");
}

#[test]
fn a_critical_header_that_is_null_is_refused() {
    let mut header = header("ES256", &["leaf", "intermediate"]);
    header["crit"] = Value::Null;
    let request_object = jws(&header, &claims(CLIENT_ID, RESPONSE_URI), &Key::of("leaf"));
    assert_refused(CLIENT_ID, &request_object, "`crit`");
}

/// The JSON object `object` with `members` written after its own, whatever names it has already.
fn with_members(object: &Value, members: &str) -> String {
    let object = object.to_string();
    format!("{},{members}}}", object.strip_suffix('}').unwrap())
}

/// Request Objects signed with the key of the leaf that have a member name twice, and that name.
fn with_a_member_name_twice() -> Vec<(String, &'static str)> {
    let header = header("ES256", &["leaf", "intermediate"]);
    let claims = claims(CLIENT_ID, RESPONSE_URI);
    let other_chain = format!(r#""x5c":{}"#, x5c(&["leaf", "intermediate"]));
    let payloads = [
        (r#""nonce":"another""#, "nonce"),
        (r#""nonce":"n-0S6_WzA2Mj""#, "nonce"),
        (r#""client_id":"x509_san_dns:verifier.example""#, "client_id"),
        (r#""response_uri":"https://verifier.example/another""#, "response_uri"),
        (r#""response_mode":"direct_post.jwt""#, "response_mode"),
        (r#""dcql_query":{"credentials":[]}"#, "dcql_query"),
        (r#""state":"another""#, "state"),
        (r#""exp":1,"exp":9999999999"#, "exp"),
        (r#""transaction_data":[{"type":"a","type":"b"}]"#, "type"),
    ];
    let headers = [
        (r#""typ":"oauth-authz-req+jwt""#, "typ"),
        (r#""alg":"ES256""#, "alg"),
        (other_chain.as_str(), "x5c"),
        (r#""extension":{"a":1,"a":2}"#, "a"),
    ];
    let sign = |header: &str, claims: &str| jws_of_text(header, claims, |message| Key::of("leaf").sign(message));
    let in_payload = payloads.map(|(members, name)| (sign(&header.to_string(), &with_members(&claims, members)), name));
    let in_header = headers.map(|(members, name)| (sign(&with_members(&header, members), &claims.to_string()), name));
    in_payload.into_iter().chain(in_header).collect()
}

#[test]
fn a_member_name_twice_in_the_header_or_the_payload_is_refused() {
    // RFC 7515, Section 4 and RFC 7519, Section 4: the names are unique.
    let accepted: Vec<_> = with_a_member_name_twice()
        .into_iter()
        .filter_map(|(request_object, name)| match verify(CLIENT_ID, &request_object) {
            Ok(_) => Some(format!("`{name}`: accepted")),
            Err(error) => {
                let error = format!("{error:#}");
                (!error.contains(&format!("duplicate member `{name}`"))).then(|| format!("`{name}`: {error}"))
            }
        })
        .collect();
    assert!(accepted.is_empty(), "{accepted:#?}");
}

#[tokio::test]
async fn the_provider_refuses_a_member_name_twice() {
    for (request_object, name) in with_a_member_name_twice() {
        let result = provider()
            .validate_request_with_x509(by_value(CLIENT_ID, &request_object), &trust())
            .await;
        let error = format!("{:#}", result.expect_err(name));
        assert!(error.contains(&format!("duplicate member `{name}`")), "{error}");
    }
}

#[test]
fn a_request_object_without_its_typ_is_refused() {
    for typ in [None, Some("JWT"), Some("jwt")] {
        let mut header = header("ES256", &["leaf", "intermediate"]);
        match typ {
            Some(typ) => header["typ"] = json!(typ),
            None => {
                header.as_object_mut().unwrap().remove("typ");
            }
        }
        let request_object = jws(&header, &claims(CLIENT_ID, RESPONSE_URI), &Key::of("leaf"));
        assert_refused(CLIENT_ID, &request_object, "not processed");
    }
}

// Refused: `x5c`.

#[test]
fn a_request_object_without_a_chain_is_refused() {
    let claims = claims(CLIENT_ID, RESPONSE_URI);
    let leaf = STANDARD.encode(der("leaf"));
    for (x5c, expected) in [
        (None, "no `x5c` header"),
        (Some(json!([])), "is empty"),
        (Some(json!(null)), "not an array"),
        (Some(json!(leaf)), "not an array"),
        (Some(json!([1])), "not a string"),
        (Some(json!([URL_SAFE_NO_PAD.encode(der("leaf"))])), "not base64-encoded"),
        (Some(json!([format!("{leaf}!")])), "not base64-encoded"),
        (
            Some(json!(["AAECAwQF"])),
            "leaf certificate of the Request Object is invalid",
        ),
        (
            Some(json!([STANDARD.encode(&der("leaf")[..100])])),
            "leaf certificate of the Request Object is invalid",
        ),
    ] {
        let mut header = json!({ "alg": "ES256", "typ": "oauth-authz-req+jwt" });
        if let Some(x5c) = &x5c {
            header["x5c"] = x5c.clone();
        }
        let request_object = jws(&header, &claims, &Key::of("leaf"));
        assert_refused(CLIENT_ID, &request_object, expected);
    }
}

#[test]
fn an_intermediate_that_does_not_decode_is_refused() {
    let mut header = header("ES256", &["leaf"]);
    header["x5c"]
        .as_array_mut()
        .unwrap()
        .push(json!(STANDARD.encode(b"not a certificate")));
    let request_object = jws(&header, &claims(CLIENT_ID, RESPONSE_URI), &Key::of("leaf"));
    assert_refused(CLIENT_ID, &request_object, "certificate 1 is invalid");
}

#[test]
fn a_chain_longer_than_the_limit_is_refused() {
    let names = [["leaf"].as_slice(), &["intermediate"; X509Resolver::MAX_CHAIN_LENGTH]].concat();
    let request_object = jws(
        &header("ES256", &names),
        &claims(CLIENT_ID, RESPONSE_URI),
        &Key::of("leaf"),
    );
    assert_refused(CLIENT_ID, &request_object, "more than 10");

    // At the limit, the copies of the intermediate add nothing.
    let names = [
        ["leaf"].as_slice(),
        &["intermediate"; X509Resolver::MAX_CHAIN_LENGTH - 1],
    ]
    .concat();
    let request_object = jws(
        &header("ES256", &names),
        &claims(CLIENT_ID, RESPONSE_URI),
        &Key::of("leaf"),
    );
    assert!(verify(CLIENT_ID, &request_object).is_ok());
}

#[test]
fn a_huge_certificate_is_refused_before_it_is_parsed() {
    let mut header = header("ES256", &["leaf"]);
    header["x5c"].as_array_mut().unwrap().push(json!(
        STANDARD.encode(vec![0x30; siopv2::x509::MAX_CERTIFICATE_LENGTH + 1])
    ));
    let request_object = jws(&header, &claims(CLIENT_ID, RESPONSE_URI), &Key::of("leaf"));
    assert_refused(CLIENT_ID, &request_object, "longer than 65536 bytes");
}

// Refused: the chain.

#[test]
fn a_chain_to_another_root_is_refused() {
    let trust = X509Trust::new(X509Resolver::from_pem(&read("other-root.pem")).unwrap());
    let error = verify_request_object(
        CLIENT_ID,
        &signed_by(CLIENT_ID, "leaf"),
        &trust,
        NOW,
        ACCEPTED,
        &DefaultVerifier,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("UnknownIssuer"), "{error:#}");
}

#[test]
fn a_chain_without_its_intermediate_is_refused() {
    let request_object = jws(
        &header("ES256", &["leaf"]),
        &claims(CLIENT_ID, RESPONSE_URI),
        &Key::of("leaf"),
    );
    assert_refused(CLIENT_ID, &request_object, "UnknownIssuer");
}

#[test]
fn a_root_is_no_trust_anchor_because_the_chain_carries_it() {
    // The whole chain up to the root, but only the other root is trusted.
    let trust = X509Trust::new(X509Resolver::from_pem(&read("other-root.pem")).unwrap());
    let request_object = jws(
        &header("ES256", &["leaf", "intermediate", "root"]),
        &claims(CLIENT_ID, RESPONSE_URI),
        &Key::of("leaf"),
    );
    let error = verify_request_object(CLIENT_ID, &request_object, &trust, NOW, ACCEPTED, &DefaultVerifier).unwrap_err();
    assert!(format!("{error:#}").contains("UnknownIssuer"), "{error:#}");
}

#[test]
fn an_expired_leaf_is_refused() {
    assert_refused(CLIENT_ID, &signed_by(CLIENT_ID, "leaf-expired"), "CertExpired");

    // A valid leaf, at a time after its validity.
    let error = verify_request_object(
        CLIENT_ID,
        &signed_by(CLIENT_ID, "leaf"),
        &trust(),
        4_900_000_000,
        ACCEPTED,
        &DefaultVerifier,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("CertExpired"), "{error:#}");
}

#[test]
fn a_leaf_not_valid_yet_is_refused() {
    assert_refused(
        CLIENT_ID,
        &signed_by(CLIENT_ID, "leaf-not-yet-valid"),
        "CertNotValidYet",
    );
}

#[test]
fn a_ca_certificate_as_leaf_is_refused() {
    assert_refused(CLIENT_ID, &signed_by(CLIENT_ID, "leaf-ca"), "CaUsedAsEndEntity");
}

#[test]
fn a_self_signed_leaf_is_refused() {
    let request_object = jws(
        &header("ES256", &["leaf-self-signed"]),
        &claims(CLIENT_ID, RESPONSE_URI),
        &Key::of("leaf-self-signed"),
    );
    assert_refused(CLIENT_ID, &request_object, "self-signed");
}

#[test]
fn a_leaf_outside_the_name_constraints_of_its_issuer_is_refused() {
    let request_object = jws(
        &header("ES256", &["leaf-outside-constraints", "constrained-intermediate"]),
        &claims(CLIENT_ID, RESPONSE_URI),
        &Key::of("leaf-outside-constraints"),
    );
    assert_refused(CLIENT_ID, &request_object, "NameConstraintViolation");
}

// Refused: the Client Identifier.

#[test]
fn a_dns_name_that_is_not_in_the_leaf_is_refused() {
    for client_id in [
        "x509_san_dns:other.example",
        "x509_san_dns:example",
        "x509_san_dns:verifier.example.org",
    ] {
        let request_object = jws(
            &header("ES256", &["leaf", "intermediate"]),
            &claims(client_id, RESPONSE_URI),
            &Key::of("leaf"),
        );
        assert_refused(client_id, &request_object, "not a DNS name of the leaf");
    }
}

#[test]
fn a_client_identifier_that_is_no_dns_name_is_refused() {
    for client_id in [
        "x509_san_dns:verifier.example.",
        "x509_san_dns:verifier.example:443",
        "x509_san_dns:https://verifier.example",
        "x509_san_dns:*.example.com",
        "x509_san_dns:192.0.2.1",
        "x509_san_dns:",
        "x509_san_dns:did:web:verifier.example",
    ] {
        let request_object = jws(
            &header("ES256", &["leaf", "intermediate"]),
            &claims(client_id, RESPONSE_URI),
            &Key::of("leaf"),
        );
        assert_refused(client_id, &request_object, "not a DNS name after");
    }
}

#[test]
fn a_dns_name_with_a_trailing_dot_in_the_leaf_matches_nothing() {
    assert_refused(
        CLIENT_ID,
        &signed_by(CLIENT_ID, "leaf-trailing-dot"),
        "not a DNS name of the leaf",
    );
}

#[test]
fn a_wildcard_dns_name_matches_nothing() {
    for client_id in ["x509_san_dns:www.example.com", "x509_san_dns:example.com"] {
        let request_object = jws(
            &header("ES256", &["leaf-wildcard", "intermediate"]),
            &claims(
                client_id,
                &format!("https://{}/post", &client_id["x509_san_dns:".len()..]),
            ),
            &Key::of("leaf-wildcard"),
        );
        assert_refused(client_id, &request_object, "not a DNS name of the leaf");
    }
}

#[test]
fn an_ip_address_in_the_leaf_is_no_dns_name() {
    let client_id = "x509_san_dns:192.0.2.1";
    let request_object = jws(
        &header("ES256", &["leaf-ip", "intermediate"]),
        &claims(client_id, "https://192.0.2.1/post"),
        &Key::of("leaf-ip"),
    );
    assert_refused(client_id, &request_object, "not a DNS name after");
}

#[test]
fn a_uri_in_the_leaf_is_no_dns_name() {
    assert_refused(
        CLIENT_ID,
        &signed_by(CLIENT_ID, "leaf-uri"),
        "not a DNS name of the leaf",
    );
}

#[test]
fn the_common_name_of_the_leaf_is_no_dns_name() {
    assert_refused(
        CLIENT_ID,
        &signed_by(CLIENT_ID, "leaf-cn-only"),
        "not a DNS name of the leaf",
    );
}

#[test]
fn a_hash_of_another_certificate_is_refused() {
    for other in ["leaf-direct", "intermediate", "root"] {
        let client_id = hash_client_id(other);
        assert_refused(&client_id, &signed_by(&client_id, "leaf"), "not the hash of the leaf");
    }
}

#[test]
fn a_hash_written_otherwise_is_refused() {
    let hash = certificate("leaf").sha256_thumbprint();
    let digest = URL_SAFE_NO_PAD.decode(&hash).unwrap();
    let mut written_otherwise = vec![
        format!("{hash}="),
        STANDARD.encode(&digest),
        hex(&digest),
        hash.to_ascii_uppercase(),
        format!(" {hash}"),
    ];
    // The SHA-256 hash of the PEM, of the public key and of the leaf in base64.
    written_otherwise.push(URL_SAFE_NO_PAD.encode(sha256(read("leaf.pem").as_bytes())));
    written_otherwise.push(URL_SAFE_NO_PAD.encode(sha256(STANDARD.encode(der("leaf")).as_bytes())));
    for hash in written_otherwise.into_iter().filter(|written| written != &hash) {
        let client_id = format!("x509_hash:{hash}");
        assert!(
            verify(&client_id, &signed_by(&client_id, "leaf")).is_err(),
            "{client_id}"
        );
    }
}

fn sha256(data: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    sha2::Sha256::digest(data).to_vec()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn a_request_object_of_another_client_is_refused() {
    let hash = hash_client_id("leaf");
    for (client_id, in_request_object) in [
        (CLIENT_ID, "x509_san_dns:alt.example"),
        ("x509_san_dns:alt.example", CLIENT_ID),
        (CLIENT_ID, hash.as_str()),
        (hash.as_str(), CLIENT_ID),
        (CLIENT_ID, "verifier.example"),
    ] {
        let request_object = jws(
            &header("ES256", &["leaf", "intermediate"]),
            &claims(in_request_object, RESPONSE_URI),
            &Key::of("leaf"),
        );
        assert_refused(client_id, &request_object, "Client id mismatch");
    }
}

#[tokio::test]
async fn a_request_object_of_another_client_is_refused_by_the_provider() {
    let request_object = jws(
        &header("ES256", &["leaf", "intermediate"]),
        &claims("x509_san_dns:alt.example", RESPONSE_URI),
        &Key::of("leaf"),
    );
    let error = provider()
        .validate_request_with_x509(by_value(CLIENT_ID, &request_object), &trust())
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("Client id mismatch"), "{error}");
}

// Refused: the request.

#[test]
fn a_response_uri_on_another_host_is_refused() {
    for response_uri in [
        "https://attacker.example/post",
        "https://alt.example/post",
        "https://verifier.example.attacker.example/post",
        "https://attacker.example/verifier.example",
        "https://verifier.example@attacker.example/post",
        "https://verifier.example./post",
        "https://sub.verifier.example/post",
        "https://192.0.2.1/post",
        "https://[2001:db8::1]/post",
    ] {
        let request_object = jws(
            &header("ES256", &["leaf", "intermediate"]),
            &claims(CLIENT_ID, response_uri),
            &Key::of("leaf"),
        );
        assert_refused(CLIENT_ID, &request_object, "is not the Client Identifier's DNS name");
    }
}

/// The URLs on the DNS name of the leaf that are no `https` URLs.
const NOT_HTTPS: [&str; 9] = [
    "http://verifier.example/post",
    "evil://verifier.example/post",
    "javascript://verifier.example/%0aalert(1)",
    "file://verifier.example/etc/passwd",
    "data://verifier.example/post",
    "wss://verifier.example/post",
    "ftp://verifier.example/post",
    "HTTP://verifier.example/post",
    "urn:verifier.example",
];

#[test]
fn a_response_uri_that_is_no_https_url_is_refused() {
    // The Wallet sends the response "via an HTTPS connection" (OpenID4VP 1.0, Section 5.2).
    for response_uri in NOT_HTTPS {
        let request_object = jws(
            &header("ES256", &["leaf", "intermediate"]),
            &claims(CLIENT_ID, response_uri),
            &Key::of("leaf"),
        );
        assert_refused(CLIENT_ID, &request_object, "is not an `https` URL");
    }
}

#[test]
fn a_redirect_uri_that_is_no_https_url_is_refused() {
    for redirect_uri in NOT_HTTPS {
        let mut claims = claims(CLIENT_ID, RESPONSE_URI);
        let object = claims.as_object_mut().unwrap();
        object.remove("response_uri");
        object.insert("response_mode".to_string(), json!("fragment"));
        object.insert("redirect_uri".to_string(), json!(redirect_uri));
        let request_object = jws(&header("ES256", &["leaf", "intermediate"]), &claims, &Key::of("leaf"));
        assert_refused(CLIENT_ID, &request_object, "is not an `https` URL");
    }
}

#[test]
fn a_second_uri_that_is_no_https_url_is_refused() {
    for uri in NOT_HTTPS {
        for claims in [
            claims_with_both(CLIENT_ID, "https://verifier.example/a", uri),
            claims_with_both(CLIENT_ID, uri, "https://verifier.example/b"),
        ] {
            let request_object = jws(&header("ES256", &["leaf", "intermediate"]), &claims, &Key::of("leaf"));
            assert_refused(CLIENT_ID, &request_object, "is not an `https` URL");
        }
    }
}

#[test]
fn plain_http_is_accepted_only_when_allowed_and_no_other_scheme_is() {
    let plain = trust().allowing_plain_http();
    for claims in [
        claims(CLIENT_ID, "http://verifier.example:8080/post"),
        claims_with_both(CLIENT_ID, "http://verifier.example/a", "https://verifier.example/b"),
        claims_with_both(CLIENT_ID, "https://verifier.example/a", "http://verifier.example/b"),
    ] {
        let request_object = jws(&header("ES256", &["leaf", "intermediate"]), &claims, &Key::of("leaf"));
        assert!(verify(CLIENT_ID, &request_object).is_err(), "{claims}");
        verify_request_object(CLIENT_ID, &request_object, &plain, NOW, ACCEPTED, &DefaultVerifier).unwrap();
    }
    for uri in NOT_HTTPS
        .iter()
        .filter(|uri| !uri.to_ascii_lowercase().starts_with("http:"))
    {
        let request_object = jws(
            &header("ES256", &["leaf", "intermediate"]),
            &claims(CLIENT_ID, uri),
            &Key::of("leaf"),
        );
        let error =
            verify_request_object(CLIENT_ID, &request_object, &plain, NOW, ACCEPTED, &DefaultVerifier).unwrap_err();
        assert!(
            format!("{error:#}").contains("is not an `https` URL"),
            "{uri}: {error:#}"
        );
    }
    // Still on the DNS name only.
    let request_object = jws(
        &header("ES256", &["leaf", "intermediate"]),
        &claims(CLIENT_ID, "http://attacker.example/post"),
        &Key::of("leaf"),
    );
    let error = verify_request_object(CLIENT_ID, &request_object, &plain, NOW, ACCEPTED, &DefaultVerifier).unwrap_err();
    assert!(
        format!("{error:#}").contains("is not the Client Identifier's DNS name"),
        "{error:#}"
    );
}

#[test]
fn a_redirect_uri_on_another_host_is_refused() {
    let mut claims = claims(CLIENT_ID, RESPONSE_URI);
    let object = claims.as_object_mut().unwrap();
    object.remove("response_uri");
    object.insert("response_mode".to_string(), json!("fragment"));
    object.insert("redirect_uri".to_string(), json!("https://attacker.example/cb"));
    let request_object = jws(&header("ES256", &["leaf", "intermediate"]), &claims, &Key::of("leaf"));
    assert_refused(CLIENT_ID, &request_object, "is not the Client Identifier's DNS name");
}

#[test]
fn an_expired_request_object_or_one_not_valid_yet_is_refused() {
    for (exp_or_nbf, expected) in [
        (json!({ "exp": NOW - 60 }), "expired"),
        (json!({ "nbf": NOW + 3600, "exp": NOW + 7200 }), "`nbf`"),
    ] {
        let mut claims = claims(CLIENT_ID, RESPONSE_URI);
        claims
            .as_object_mut()
            .unwrap()
            .extend(exp_or_nbf.as_object().unwrap().clone());
        let request_object = jws(&header("ES256", &["leaf", "intermediate"]), &claims, &Key::of("leaf"));
        assert_refused(CLIENT_ID, &request_object, expected);
    }
}

#[test]
fn a_request_object_that_is_no_authorization_request_is_refused() {
    for claims in [
        json!({ "client_id": CLIENT_ID }),
        json!([CLIENT_ID]),
        json!("x509_san_dns:verifier.example"),
    ] {
        let request_object = jws(&header("ES256", &["leaf", "intermediate"]), &claims, &Key::of("leaf"));
        assert_refused(CLIENT_ID, &request_object, "not an authorization request");
    }
}

/// Writes the seeds of the `x509_request_object` fuzz target: signed Request Objects of the leaves of `tests/x509/`,
/// most with the Client Identifier they are for on the first line. Run after `tests/x509/generate.sh`:
/// `cargo test -p siopv2 --test x509_request_objects -- --ignored write_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz seeds"]
fn write_fuzz_seeds() {
    let seeds = format!("{}/../fuzz/seeds/x509_request_object", env!("CARGO_MANIFEST_DIR"));
    std::fs::create_dir_all(&seeds).unwrap();
    let hash = hash_client_id("leaf");
    let with_kid = {
        let mut header = header("ES256", &["leaf", "intermediate"]);
        header["kid"] = json!("did:example:verifier#key-1");
        jws(&header, &claims(CLIENT_ID, RESPONSE_URI), &Key::of("leaf"))
    };
    for (name, client_id, request_object) in [
        (
            "x509-san-dns-with-intermediate",
            CLIENT_ID.to_string(),
            signed_by(CLIENT_ID, "leaf"),
        ),
        (
            "x509-hash-with-intermediate",
            hash.clone(),
            jws(
                &header("ES256", &["leaf", "intermediate"]),
                &claims(&hash, "https://elsewhere.example/post"),
                &Key::of("leaf"),
            ),
        ),
        (
            "x509-san-dns-ed25519",
            CLIENT_ID.to_string(),
            jws(
                &header("EdDSA", &["leaf-ed25519", "intermediate"]),
                &claims(CLIENT_ID, RESPONSE_URI),
                &Key::of("leaf-ed25519"),
            ),
        ),
        (
            "x509-san-dns-without-intermediate",
            CLIENT_ID.to_string(),
            jws(
                &header("ES256", &["leaf-direct"]),
                &claims(CLIENT_ID, RESPONSE_URI),
                &Key::of("leaf-direct"),
            ),
        ),
        ("x509-san-dns-with-kid", CLIENT_ID.to_string(), with_kid),
        (
            "oid4vp-request-object-example-section-5-10-1",
            "x509_san_dns:client.example.org".to_string(),
            jws(
                &header("ES256", &["leaf-client-example-org", "intermediate"]),
                &section_5_10_1_example(),
                &Key::of("leaf-client-example-org"),
            ),
        ),
        (
            "x509-san-dns-name-constrained",
            "x509_san_dns:api.allowed.example".to_string(),
            jws(
                &header("ES256", &["leaf-inside-constraints", "constrained-intermediate"]),
                &claims("x509_san_dns:api.allowed.example", "https://api.allowed.example/post"),
                &Key::of("leaf-inside-constraints"),
            ),
        ),
        (
            "x509-san-dns-expired-leaf",
            CLIENT_ID.to_string(),
            signed_by(CLIENT_ID, "leaf-expired"),
        ),
    ] {
        assert_eq!(
            verify(&client_id, &request_object).is_ok(),
            name != "x509-san-dns-expired-leaf",
            "{name}"
        );
        std::fs::write(format!("{seeds}/{name}.txt"), format!("{client_id}\n{request_object}")).unwrap();
    }
    // Without a Client Identifier: the target takes the one the payload claims.
    std::fs::write(
        format!("{seeds}/x509-san-dns-client-id-from-payload.txt"),
        signed_by(CLIENT_ID, "leaf"),
    )
    .unwrap();
    // `S` and a payload: the target signs it with the key of `leaf`, with `leaf` and `intermediate` in `x5c`.
    let with = |mut claims: Value, extra: Value| {
        claims
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        claims
    };
    for (name, payload) in [
        ("signed-x509-san-dns", claims(CLIENT_ID, RESPONSE_URI)),
        (
            "signed-x509-san-dns-exp-nbf",
            with(
                claims(CLIENT_ID, RESPONSE_URI),
                json!({ "exp": NOW + 600, "nbf": NOW - 600 }),
            ),
        ),
        (
            "signed-x509-san-dns-both-uris",
            claims_with_both(CLIENT_ID, "https://verifier.example/a", "https://verifier.example/b"),
        ),
        (
            "signed-x509-san-dns-redirect-uri",
            with(
                claims(CLIENT_ID, RESPONSE_URI),
                json!({ "response_mode": "fragment", "redirect_uri": "https://verifier.example/cb" }),
            ),
        ),
        ("signed-x509-hash", claims(&hash, "https://elsewhere.example/post")),
        (
            "signed-x509-san-dns-http",
            claims(CLIENT_ID, "http://verifier.example/post"),
        ),
    ] {
        let payload = serde_json::to_vec(&payload).unwrap();
        let mut seed = b"S".to_vec();
        seed.extend_from_slice(&payload);
        std::fs::write(format!("{seeds}/{name}.txt"), seed).unwrap();
    }
}

/// The claims of [`claims`] with a `redirect_uri` and a `response_uri`, in this order.
fn claims_with_both(client_id: &str, redirect_uri: &str, response_uri: &str) -> Value {
    let mut claims = claims(client_id, response_uri);
    let object = claims.as_object_mut().unwrap();
    let response_uri = object.remove("response_uri").unwrap();
    object.insert("redirect_uri".to_string(), json!(redirect_uri));
    object.insert("response_uri".to_string(), response_uri);
    claims
}

#[test]
fn a_request_object_with_both_uris_on_the_dns_name_is_authenticated() {
    // Refusing it (OpenID4VP 1.0, Section 8.2: "When the response_uri parameter is present, the redirect_uri
    // Authorization Request parameter MUST NOT be present") is the caller's, which can then send the error response
    // to a URI the certificate covers.
    let claims = claims_with_both(
        CLIENT_ID,
        "https://verifier.example/a",
        "https://Verifier.Example:8443/b",
    );
    let request_object = jws(&header("ES256", &["leaf", "intermediate"]), &claims, &Key::of("leaf"));

    let (request, _) = verify(CLIENT_ID, &request_object).unwrap();

    let left = ["redirect_uri", "response_uri"]
        .iter()
        .filter(|parameter| request.body.extension.get(**parameter).is_some())
        .count();
    assert_eq!(left, 1, "the request still carries both");
}

#[test]
fn a_good_redirect_uri_next_to_a_response_uri_on_another_host_is_refused() {
    for response_uri in [
        "https://attacker.example/b",
        "https://verifier.example.attacker.example/b",
        "https://verifier.example@attacker.example/b",
        "https://192.0.2.1/b",
    ] {
        let claims = claims_with_both(CLIENT_ID, "https://verifier.example/a", response_uri);
        let request_object = jws(&header("ES256", &["leaf", "intermediate"]), &claims, &Key::of("leaf"));
        assert_refused(CLIENT_ID, &request_object, "is not the Client Identifier's DNS name");
    }
}

#[test]
fn a_good_response_uri_next_to_a_redirect_uri_on_another_host_is_refused() {
    for redirect_uri in [
        "https://attacker.example/a",
        "https://verifier.example.attacker.example/a",
        "https://verifier.example@attacker.example/a",
    ] {
        let claims = claims_with_both(CLIENT_ID, redirect_uri, "https://verifier.example/b");
        let request_object = jws(&header("ES256", &["leaf", "intermediate"]), &claims, &Key::of("leaf"));
        assert_refused(CLIENT_ID, &request_object, "is not the Client Identifier's DNS name");
    }
}

#[test]
fn a_second_uri_that_is_no_uri_is_refused() {
    for (redirect_uri, response_uri) in [
        (json!("https://verifier.example/a"), json!(5)),
        (json!("https://verifier.example/a"), json!("not a uri")),
        (
            json!(["https://verifier.example/a"]),
            json!("https://verifier.example/b"),
        ),
    ] {
        let mut claims = claims(CLIENT_ID, RESPONSE_URI);
        let object = claims.as_object_mut().unwrap();
        object.remove("response_uri");
        object.insert("redirect_uri".to_string(), redirect_uri);
        object.insert("response_uri".to_string(), response_uri);
        let request_object = jws(&header("ES256", &["leaf", "intermediate"]), &claims, &Key::of("leaf"));
        assert!(verify(CLIENT_ID, &request_object).is_err(), "{claims}");
    }
}

#[test]
fn both_uris_are_not_compared_for_a_trusted_client_or_a_hash() {
    let claims = claims_with_both(CLIENT_ID, "https://other.example/a", "https://another.example/b");
    let request_object = jws(&header("ES256", &["leaf", "intermediate"]), &claims, &Key::of("leaf"));
    let trusting = trust().with_any_redirect_uri_for([CLIENT_ID]);
    assert!(verify_request_object(CLIENT_ID, &request_object, &trusting, NOW, ACCEPTED, &DefaultVerifier).is_ok());

    let client_id = hash_client_id("leaf");
    let claims = claims_with_both(&client_id, "https://other.example/a", "https://another.example/b");
    let request_object = jws(&header("ES256", &["leaf", "intermediate"]), &claims, &Key::of("leaf"));
    assert!(verify(&client_id, &request_object).is_ok());
}
