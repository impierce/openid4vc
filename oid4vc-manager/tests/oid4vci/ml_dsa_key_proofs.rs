//! Key proofs that carry an ML-DSA key by value, through the Credential Endpoint: a `jwk` header with an `AKP` key
//! (RFC 9964). A wallet whose key is an ML-DSA key has no `did:key` or `did:jwk` for it, so this is how it proves
//! the key to a Credential Issuer that resolves no identifier of it.

use crate::common::{
    get_jwt_claims, local_http_client,
    memory_storage::{ACCESS_TOKEN, MemoryStorage},
};
use oid4vc_core::{
    jwt::{Jwk, JwsAlgorithm},
    test_utils::KeyStoreSubject,
};
use oid4vc_manager::{
    managers::credential_issuer::CredentialIssuerManager, methods::key_method::KeySubject,
    servers::credential_issuer::Server,
};
use oid4vci::{
    Wallet,
    credential_issuer::credential_configurations_supported::AlgIdentifier,
    credential_response::CredentialResponseType,
    proof::{KeyProofMetadata, ProofType},
    token_request::TokenRequest,
};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::sync::Arc;

const ML_DSA: [JwsAlgorithm; 3] = [JwsAlgorithm::MlDsa44, JwsAlgorithm::MlDsa65, JwsAlgorithm::MlDsa87];
const CONFIGURATION: &str = "DriverLicense_JWT";
/// The largest request body the Credential Issuer reads.
const MAX_REQUEST_BODY: usize = 2 * 1024 * 1024;

/// A started Credential Issuer whose Credential Configurations bind to a JWK and list `listed` for `jwt` proofs, and
/// that takes key proofs in `accepted`: in EdDSA and ES256 when `None`, as a Credential Issuer does unless told
/// otherwise.
async fn credential_issuer(accepted: Option<Vec<JwsAlgorithm>>, listed: &[&str]) -> Server<MemoryStorage> {
    let mut credential_issuer_manager =
        CredentialIssuerManager::new(None, MemoryStorage, Arc::new(KeySubject::new().await.unwrap())).unwrap();
    if let Some(accepted) = accepted {
        credential_issuer_manager = credential_issuer_manager.with_proof_signing_algorithms(accepted);
    }
    for credential_configuration in credential_issuer_manager
        .credential_issuer
        .metadata
        .credential_configurations_supported
        .values_mut()
    {
        credential_configuration.cryptographic_binding_methods_supported = vec!["jwk".to_string()];
        credential_configuration.proof_types_supported = [(
            ProofType::Jwt,
            KeyProofMetadata {
                proof_signing_alg_values_supported: listed
                    .iter()
                    .map(|algorithm| AlgIdentifier::String(algorithm.to_string()))
                    .collect(),
            },
        )]
        .into_iter()
        .collect();
    }
    let mut credential_issuer = Server::<_>::setup(credential_issuer_manager, None)
        .unwrap()
        .detached(true);
    credential_issuer.start_server().await.unwrap();
    credential_issuer
}

/// A Credential Issuer that takes key proofs in every ML-DSA parameter set, next to EdDSA and ES256.
async fn credential_issuer_taking_ml_dsa() -> Server<MemoryStorage> {
    let accepted = [JwsAlgorithm::EdDSA, JwsAlgorithm::ES256].into_iter().chain(ML_DSA);
    credential_issuer(
        Some(accepted.collect()),
        &["EdDSA", "ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
    )
    .await
}

/// A wallet's subject with a new key for `algorithm`.
async fn subject(algorithm: JwsAlgorithm) -> Arc<KeyStoreSubject> {
    Arc::new(
        KeyStoreSubject::new("did:test:wallet", "key-1", algorithm)
            .await
            .unwrap(),
    )
}

/// The key of `subject` as a `jwk` header carries it: `kty`, `alg` and `pub` for an `AKP` key (RFC 9964, Section 3).
fn jwk_of(subject: &KeyStoreSubject) -> Value {
    let key: &Jwk = subject.public_jwk();
    match key.kty() {
        "AKP" => json!({ "kty": "AKP", "alg": key.alg().unwrap(), "pub": key.pub_key().unwrap() }),
        _ => {
            let mut key = serde_json::to_value(key).unwrap();
            key.as_object_mut()
                .unwrap()
                .retain(|name, _| ["kty", "crv", "x", "y"].contains(&name.as_str()));
            key
        }
    }
}

/// The key proof `subject` signs for `credential_issuer` over a header that names `alg` and carries `jwk`.
async fn key_proof(
    credential_issuer: &Server<MemoryStorage>,
    subject: &KeyStoreSubject,
    jwk: &Value,
    header_suffix: &str,
) -> String {
    let header = format!(
        r#"{{"alg":"{}","typ":"openid4vci-proof+jwt","jwk":{jwk}{header_suffix}}}"#,
        subject.algorithm()
    );
    subject
        .sign_text(&header, &claims(credential_issuer, 1_701_960_444))
        .await
        .unwrap()
}

/// The claims of a key proof for `credential_issuer`, as the text of a payload.
fn claims(credential_issuer: &Server<MemoryStorage>, iat: i64) -> String {
    let aud = credential_issuer
        .credential_issuer_manager
        .credential_issuer_url()
        .unwrap();
    json!({ "aud": aud, "iat": iat, "nonce": "LarRGSbmUPYtRYO6BQ4yn8" }).to_string()
}

/// A Credential Request for [`CONFIGURATION`] with these key proofs.
fn credential_request(proofs: &[String]) -> String {
    json!({ "credential_configuration_id": CONFIGURATION, "proofs": { "jwt": proofs } }).to_string()
}

/// What the Credential Endpoint of `credential_issuer` answers to this request body: the status and the body.
async fn post(credential_issuer: &Server<MemoryStorage>, body: String) -> (StatusCode, String) {
    let credential_endpoint = credential_issuer
        .credential_issuer_manager
        .credential_issuer
        .metadata
        .credential_endpoint
        .clone();
    let response = local_http_client()
        .post(credential_endpoint)
        .bearer_auth(ACCESS_TOKEN.as_str())
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    (response.status(), response.text().await.unwrap())
}

/// What the Credential Endpoint answers to a request with this body that is longer than it reads: the status.
///
/// The request announces the whole body but sends only [`MAX_REQUEST_BODY`] + 1 bytes of it, the bytes the Credential
/// Endpoint reads before it refuses. A server that refuses a body closes the connection; bytes sent after it stopped
/// reading make some systems reset the connection and drop the answer.
async fn status_of_a_too_long_request(credential_issuer: &Server<MemoryStorage>, body: String) -> StatusCode {
    use std::io::{BufRead, BufReader, Write};

    assert!(body.len() > MAX_REQUEST_BODY, "{} bytes", body.len());
    let credential_endpoint = credential_issuer
        .credential_issuer_manager
        .credential_issuer
        .metadata
        .credential_endpoint
        .clone();
    let address = credential_endpoint.socket_addrs(|| None).unwrap()[0];
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n",
        credential_endpoint.path(),
        ACCESS_TOKEN.as_str(),
        body.len()
    );
    tokio::task::spawn_blocking(move || {
        let mut stream = std::net::TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(60)))
            .unwrap();
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(&body.as_bytes()[..=MAX_REQUEST_BODY]).unwrap();
        let mut status_line = String::new();
        BufReader::new(stream).read_line(&mut status_line).unwrap();
        let status = status_line
            .split(' ')
            .nth(1)
            .unwrap_or_else(|| panic!("{status_line:?}"));
        StatusCode::from_u16(status.parse().unwrap()).unwrap()
    })
    .await
    .unwrap()
}

/// Asserts that the Credential Endpoint issues one credential for this request.
async fn assert_issued(credential_issuer: &Server<MemoryStorage>, body: String, case: &str) {
    let (status, text) = post(credential_issuer, body).await;
    assert_eq!(status, StatusCode::OK, "{case}: {text}");
    let response: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(response["credentials"].as_array().unwrap().len(), 1, "{case}");
}

/// Asserts that the Credential Endpoint refuses the key proofs of this request.
async fn assert_refused(credential_issuer: &Server<MemoryStorage>, body: String, case: &str) {
    let (status, text) = post(credential_issuer, body).await;
    assert_eq!(
        (status, text.as_str()),
        (StatusCode::BAD_REQUEST, r#""Invalid proofs""#),
        "{case}"
    );
}

/// A Wallet whose only algorithm is ML-DSA gets a credential from a Credential Issuer that binds to a JWK and takes
/// the algorithm: metadata, token and credential, each over HTTP.
#[tokio::test]
async fn a_wallet_with_an_ml_dsa_key_only_gets_a_credential_for_a_proof_that_carries_its_key() {
    for algorithm in ML_DSA {
        let credential_issuer = credential_issuer(
            Some(vec![JwsAlgorithm::EdDSA, JwsAlgorithm::ES256, algorithm]),
            &["EdDSA", "ES256", algorithm.as_str()],
        )
        .await;
        let subject = subject(algorithm).await;
        let wallet: Wallet = Wallet::new(subject.clone(), vec!["did:test"], vec![algorithm])
            .unwrap()
            .with_http_client(local_http_client());

        let credential_offer = credential_issuer.credential_issuer_manager.credential_offer().unwrap();
        let credential_issuer_url = credential_offer.credential_issuer.url();
        let authorization_server_metadata = wallet
            .get_authorization_server_metadata(credential_issuer_url.clone())
            .await
            .unwrap();
        let credential_issuer_metadata = wallet
            .get_credential_issuer_metadata(credential_issuer_url)
            .await
            .unwrap();
        let token_request = TokenRequest::PreAuthorizedCode {
            pre_authorized_code: credential_offer
                .grants
                .unwrap()
                .pre_authorized_code
                .unwrap()
                .pre_authorized_code,
            tx_code: Some("493536".to_string()),
            authorization_details: None,
        };
        let token_response = wallet
            .get_access_token(authorization_server_metadata.token_endpoint.unwrap(), token_request)
            .await
            .unwrap();
        let credential_configuration =
            credential_issuer_metadata.credential_configurations_supported[CONFIGURATION].clone();
        assert_eq!(
            credential_configuration.cryptographic_binding_methods_supported,
            ["jwk"]
        );

        let credential_response = wallet
            .get_credential(
                credential_issuer_metadata,
                &token_response,
                None,
                CONFIGURATION.to_string(),
                &credential_configuration,
                true,
            )
            .await
            .unwrap_or_else(|error| panic!("{algorithm}: {error}"));

        let CredentialResponseType::Immediate { credentials, .. } = credential_response.credential else {
            panic!("{algorithm}: a deferred Credential Response");
        };
        assert_eq!(credentials.len(), 1, "{algorithm}");
        // The credential is bound to the key the proof carried, which no identifier names.
        let claims = get_jwt_claims(&json!(credentials[0].credential));
        assert_eq!(claims["cnf"], json!({ "jwk": jwk_of(&subject) }), "{algorithm}");
        assert!(claims.get("sub").is_none(), "{algorithm}");
        assert!(claims["vc"]["credentialSubject"].get("id").is_none(), "{algorithm}");
    }
}

/// The Credential Endpoint takes an ML-DSA key proof only when the Credential Issuer takes key proofs in its
/// algorithm and the Credential Configuration lists it.
#[tokio::test]
async fn the_credential_endpoint_takes_an_ml_dsa_jwk_proof_only_in_an_algorithm_it_accepts_and_lists() {
    let every_name = ["EdDSA", "ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

    for algorithm in ML_DSA {
        let subject = subject(algorithm).await;
        let request = async |credential_issuer: &Server<MemoryStorage>| {
            credential_request(&[key_proof(credential_issuer, &subject, &jwk_of(&subject), "").await])
        };
        let others: Vec<JwsAlgorithm> = [JwsAlgorithm::EdDSA, JwsAlgorithm::ES256]
            .into_iter()
            .chain(ML_DSA)
            .filter(|other| *other != algorithm)
            .collect();
        let other_names: Vec<&str> = others.iter().map(|other| other.as_str()).collect();
        let with_the_algorithm: Vec<JwsAlgorithm> = others.iter().copied().chain([algorithm]).collect();

        // A Credential Issuer takes key proofs in EdDSA and ES256 unless told otherwise, whatever it lists.
        let by_default = credential_issuer(None, &every_name).await;
        assert_refused(&by_default, request(&by_default).await, "not accepted by default").await;
        // Told to take the other algorithms, the other parameter sets among them.
        let taking_others = credential_issuer(Some(others), &every_name).await;
        assert_refused(&taking_others, request(&taking_others).await, "not accepted").await;
        // Accepted, and not listed by the Credential Configuration.
        let listing_others = credential_issuer(Some(with_the_algorithm.clone()), &other_names).await;
        assert_refused(&listing_others, request(&listing_others).await, "not listed").await;

        // The control: accepted and listed.
        let taking_it = credential_issuer(Some(with_the_algorithm), &[algorithm.as_str()]).await;
        assert_issued(&taking_it, request(&taking_it).await, algorithm.as_str()).await;
    }
}

#[tokio::test]
async fn the_credential_endpoint_refuses_an_ml_dsa_jwk_proof_whose_key_or_signature_is_not_right() {
    let credential_issuer = credential_issuer_taking_ml_dsa().await;
    let classical = subject(JwsAlgorithm::EdDSA).await;

    for (index, algorithm) in ML_DSA.into_iter().enumerate() {
        let subject = subject(algorithm).await;
        let another_set = ML_DSA[(index + 1) % ML_DSA.len()];
        let key_of_another_set = jwk_of(self::subject(another_set).await.as_ref());
        let key = jwk_of(&subject);
        let public_key = key["pub"].as_str().unwrap();
        let with = |name: &str, value: Value| {
            let mut key = key.clone();
            key[name] = value;
            key
        };

        // The control: the proof with the key as it is.
        let valid = key_proof(&credential_issuer, &subject, &key, "").await;
        assert_issued(
            &credential_issuer,
            credential_request(std::slice::from_ref(&valid)),
            "control",
        )
        .await;

        // Each proof is signed correctly by the key whose `pub` it carries, or started from.
        for (case, jwk) in [
            (
                "the `alg` of another parameter set",
                with("alg", json!(another_set.as_str())),
            ),
            ("an `alg` that is not ML-DSA", with("alg", json!("ES256"))),
            ("no `alg`", with("alg", Value::Null)),
            ("a `pub` three bytes short", with("pub", json!(&public_key[4..]))),
            (
                "a `pub` three bytes long",
                with("pub", json!(format!("AAAA{public_key}"))),
            ),
            (
                "the `pub` of another parameter set",
                with("pub", key_of_another_set["pub"].clone()),
            ),
            ("the key of another parameter set", key_of_another_set.clone()),
            ("another `kty`", with("kty", json!("OKP"))),
            ("an `OKP` key", jwk_of(&classical)),
            // The seed of the key (RFC 9964, Section 4).
            (
                "a `priv`",
                with("priv", json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")),
            ),
        ] {
            let proof = key_proof(&credential_issuer, &subject, &jwk, "").await;
            assert_refused(&credential_issuer, credential_request(&[proof]), case).await;
        }
        // An `AKP` key in a proof signed with EdDSA.
        let proof = key_proof(&credential_issuer, &classical, &key, "").await;
        assert_refused(
            &credential_issuer,
            credential_request(&[proof]),
            "an `AKP` key for EdDSA",
        )
        .await;

        // "jwk: ... It MUST NOT be present if kid is present" (OpenID4VCI 1.0, Appendix F.1).
        let proof = key_proof(&credential_issuer, &subject, &key, r#","kid":"did:test:wallet#key-1""#).await;
        assert_refused(&credential_issuer, credential_request(&[proof]), "a `kid` and a `jwk`").await;

        // The signature of the valid proof over another payload, and with another first byte.
        let [header, payload, signature]: [&str; 3] = valid.split('.').collect::<Vec<_>>().try_into().unwrap();
        let header_text = format!(r#"{{"alg":"{algorithm}","typ":"openid4vci-proof+jwt","jwk":{key}}}"#);
        let later = subject
            .sign_text(&header_text, &claims(&credential_issuer, 1_701_960_445))
            .await
            .unwrap();
        let [same_header, another_payload, _]: [&str; 3] = later.split('.').collect::<Vec<_>>().try_into().unwrap();
        assert_eq!(same_header, header);
        assert_ne!(another_payload, payload);
        let tampered_payload = [header, another_payload, signature].join(".");
        assert_refused(
            &credential_issuer,
            credential_request(&[tampered_payload]),
            "another payload",
        )
        .await;
        let first = if signature.starts_with('A') { "B" } else { "A" };
        let tampered_signature = [header, payload, &format!("{first}{}", &signature[1..])].join(".");
        assert_refused(
            &credential_issuer,
            credential_request(&[tampered_signature]),
            "another signature",
        )
        .await;

        // One proof that is not valid among valid ones.
        let not_valid = key_proof(&credential_issuer, &subject, &with("alg", Value::Null), "").await;
        let request = credential_request(&[valid.clone(), not_valid, valid.clone()]);
        assert_refused(&credential_issuer, request, "one of three").await;

        // The control again: the endpoint still issues for the valid proof.
        assert_issued(&credential_issuer, credential_request(&[valid]), "control").await;
    }
}

/// An ML-DSA key proof that carries its key is far longer than any other: 5.8, 8.1 and 11.1 kB for the three parameter
/// sets (RFC 9964, Table 1: a public key of 1312, 1952 and 2592 bytes, in base64url in the key and once more in the
/// header, and a signature of 2420, 3309 and 4627 bytes in base64url). The Credential Endpoint reads a request of
/// [`MAX_REQUEST_BODY`] bytes, and no longer one.
#[tokio::test]
async fn the_credential_endpoint_reads_a_request_with_ml_dsa_key_proofs_and_none_far_longer() {
    let credential_issuer = credential_issuer_taking_ml_dsa().await;
    let base64url_length = |bytes: usize| (bytes * 4).div_ceil(3);

    let mut proofs = vec![];
    for (algorithm, public_key_length, signature_length) in [
        (JwsAlgorithm::MlDsa44, 1312, 2420),
        (JwsAlgorithm::MlDsa65, 1952, 3309),
        (JwsAlgorithm::MlDsa87, 2592, 4627),
    ] {
        let subject = subject(algorithm).await;
        let proof = key_proof(&credential_issuer, &subject, &jwk_of(&subject), "").await;
        // The key is in base64url in the `jwk`, and the header that holds it is in base64url again.
        let key_and_signature =
            base64url_length(base64url_length(public_key_length)) + base64url_length(signature_length);
        assert!(
            proof.len() > key_and_signature && proof.len() < key_and_signature + 512,
            "{algorithm}: {} bytes",
            proof.len()
        );

        let request = credential_request(std::slice::from_ref(&proof));
        assert!(request.len() > proof.len() && request.len() < MAX_REQUEST_BODY / 100);
        assert_issued(&credential_issuer, request, algorithm.as_str()).await;
        proofs.push(proof);
    }
    let lengths: Vec<usize> = proofs.iter().map(String::len).collect();
    assert!(lengths[0] > 5_700 && lengths[0] < 5_900, "{lengths:?}");
    assert!(lengths[1] > 8_000 && lengths[1] < 8_300, "{lengths:?}");
    assert!(lengths[2] > 11_000 && lengths[2] < 11_300, "{lengths:?}");

    // Several proofs in one request, of every parameter set: 16 of each.
    let many: Vec<String> = proofs.iter().cycle().take(48).cloned().collect();
    let request = credential_request(&many);
    assert!(request.len() > 390_000, "{}", request.len());
    assert_issued(&credential_issuer, request, "48 proofs").await;

    // A request of exactly the longest length is read, and one byte more is not: the same request, followed by the
    // whitespace JSON allows.
    let request = credential_request(&proofs[2..]);
    let padded_to = |length: usize| format!("{request}{}", " ".repeat(length - request.len()));
    assert_issued(&credential_issuer, padded_to(MAX_REQUEST_BODY), "the longest request").await;
    for length in [MAX_REQUEST_BODY + 1, 2 * MAX_REQUEST_BODY] {
        let status = status_of_a_too_long_request(&credential_issuer, padded_to(length)).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{length} bytes");
    }

    // A proof far longer than any key proof is: the valid one with 4 MiB added to its signature.
    let far_longer = format!("{}{}", proofs[2], "A".repeat(4 * 1024 * 1024));
    let status = status_of_a_too_long_request(&credential_issuer, credential_request(&[far_longer])).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // Long, and read: a signature that is not one of the algorithm is refused as any proof that is not valid.
    let too_long_a_signature = format!("{}{}", proofs[2], "A".repeat(1024 * 1024));
    assert_refused(
        &credential_issuer,
        credential_request(&[too_long_a_signature]),
        "a signature of 1 MiB",
    )
    .await;
}
