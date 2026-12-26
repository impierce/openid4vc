//! `mso_mdoc` presentations (OpenID4VP 1.0, Appendix B.2), from the Wallet's `Document::sign` to the Verifier's
//! `VpTokenValidator`. The issuer signs with a leaf certificate of `siopv2/tests/x509/`.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use identity_kit::{
    jose::{CertifiedSigner, JwsAlgorithm, KeyType, SignError, Signer},
    keys::{InMemoryKeyStore, KeySigner, KeySpec, KeyStore as _},
    mdoc::{MdocBuilder, MdocValidationError, ValidityInfo, cbor::Value},
    resolver::X509Resolver,
    status_list::StatusListRef,
    vc::{
        Timestamp,
        validation::{CredentialStatus, StatusCheck, StatusError, TimeOptions},
    },
};
use oid4vp::{
    VpToken,
    dcql::dcql_query::DcqlQuery,
    encryption::EcdhKey,
    mdoc::{DeviceNameSpaces, DeviceResponse, Document, IssuerSigned, ResponseTarget},
    token::vp_token_validator::{DecodedVpToken, VpTokenValidationError, VpTokenValidator},
};
use p256::{ecdsa::SigningKey, pkcs8::DecodePrivateKey as _};
use serde_json::json;

/// The example query for an mdoc of OpenID4VP 1.0, Appendix D.
const QUERY: &str = include_str!("examples/query_lang/simple_mdoc.json");
const DOC_TYPE: &str = "org.iso.7367.1.mVRC";

const ROOT: &str = include_str!("../../siopv2/tests/x509/root.pem");
const OTHER_ROOT: &str = include_str!("../../siopv2/tests/x509/other-root.pem");
const INTERMEDIATE: &str = include_str!("../../siopv2/tests/x509/intermediate.pem");
const LEAF: &str = include_str!("../../siopv2/tests/x509/leaf.pem");
const LEAF_KEY: &str = include_str!("../../siopv2/tests/x509/leaf.key");

const CLIENT_ID: &str = "x509_san_dns:verifier.example";
const NONCE: &str = "n-0S6_WzA2Mj";

struct IssuerKey(SigningKey);

#[async_trait::async_trait]
impl Signer for IssuerKey {
    fn alg(&self) -> JwsAlgorithm {
        JwsAlgorithm::ES256
    }

    fn kid(&self) -> Option<&str> {
        None
    }

    async fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignError> {
        let signature: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(&self.0, signing_input);
        Ok(signature.to_bytes().to_vec())
    }
}

/// A status check that finds the credential of index 1 revoked and every other one valid.
struct FirstRevoked;

#[async_trait::async_trait]
impl StatusCheck for FirstRevoked {
    async fn check(&self, status: CredentialStatus<'_>, _: TimeOptions) -> Result<(), StatusError> {
        match status {
            CredentialStatus::StatusClaim(status) if status.status_list.as_ref().is_some_and(|list| list.idx == 1) => {
                Err(StatusError::Invalid("revoked".into()))
            }
            _ => Ok(()),
        }
    }
}

fn der(pem: &str) -> Vec<u8> {
    let body: String = pem.lines().filter(|line| !line.starts_with("-----")).collect();
    STANDARD.decode(body).unwrap()
}

fn issuer() -> CertifiedSigner<IssuerKey> {
    let key = SigningKey::from_pkcs8_der(&der(LEAF_KEY)).unwrap();
    CertifiedSigner::new(IssuerKey(key), vec![der(LEAF), der(INTERMEDIATE)])
}

type Device = KeySigner<InMemoryKeyStore>;

async fn device() -> Device {
    let key_store = InMemoryKeyStore::new();
    let key = key_store
        .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256))
        .await
        .unwrap();
    KeySigner::new(key_store, key, JwsAlgorithm::ES256).await.unwrap()
}

fn builder(device: &Device, doc_type: &str) -> MdocBuilder {
    let now = Timestamp::now();
    let validity = ValidityInfo::new(now, Timestamp::from_unix_seconds(now.unix_seconds() + 3600).unwrap());
    MdocBuilder::new(doc_type, device.public_jwk().clone(), validity)
        .with_element("org.iso.7367.1", "vehicle_holder", "Martin Doe")
        .with_element("org.iso.7367.1", "registration_number", "XY-123")
        .with_element("org.iso.18013.5.1", "first_name", "Martin")
}

fn target() -> ResponseTarget {
    ResponseTarget::new("https://verifier.example/post")
}

async fn document(mdoc: IssuerSigned, device: &Device, target: &ResponseTarget) -> Document {
    let transcript = target.session_transcript(CLIENT_ID, NONCE).unwrap();
    Document::sign(mdoc, DeviceNameSpaces::new(), &transcript, device)
        .await
        .unwrap()
}

/// A presentation of `document` alone.
fn presentation(document: Document) -> String {
    DeviceResponse::new(vec![document]).to_base64url()
}

fn vp_token(presentations: &[String]) -> VpToken {
    serde_json::from_value(json!({ "my_credential": presentations })).unwrap()
}

/// The VP Token of a Wallet that answers [`QUERY`] for [`target`].
async fn answer() -> VpToken {
    let device = device().await;
    let mdoc = builder(&device, DOC_TYPE).sign(&issuer()).await.unwrap();
    let disclosed = mdoc.select(|_, element| element != "registration_number");
    vp_token(&[presentation(document(disclosed, &device, &target()).await)])
}

fn query() -> DcqlQuery {
    let query: DcqlQuery = serde_json::from_str(QUERY).unwrap();
    query.validate_all().unwrap();
    query
}

/// [`QUERY`] with the member `name` of its credential query set to `value`.
fn query_with(name: &str, value: serde_json::Value) -> DcqlQuery {
    let mut query: serde_json::Value = serde_json::from_str(QUERY).unwrap();
    query["credentials"][0][name] = value;
    serde_json::from_value(query).unwrap()
}

fn validator() -> VpTokenValidator<X509Resolver> {
    VpTokenValidator::new(X509Resolver::from_pem(ROOT).unwrap(), FirstRevoked)
}

async fn validate(query: &DcqlQuery, vp_token: &VpToken) -> Result<DecodedVpToken, VpTokenValidationError> {
    validator()
        .validate_vp_token_sent_to(query, vp_token, CLIENT_ID, NONCE, &target())
        .await
}

fn assert_device_signature_refused(result: Result<DecodedVpToken, VpTokenValidationError>) {
    assert!(
        matches!(
            result,
            Err(VpTokenValidationError::MdocValidation(
                MdocValidationError::DeviceSignature(_)
            ))
        ),
        "{result:?}"
    );
}

#[tokio::test]
async fn a_presentation_decodes_to_the_disclosed_data_elements() {
    let decoded = validate(&query(), &answer().await).await.unwrap();
    assert_eq!(
        serde_json::to_value(decoded).unwrap(),
        json!({ "my_credential": [{
            "org.iso.7367.1": { "vehicle_holder": "Martin Doe" },
            "org.iso.18013.5.1": { "first_name": "Martin" }
        }] })
    );
}

#[tokio::test]
async fn a_presentation_for_another_request_is_refused() {
    let vp_token = answer().await;
    let validator = validator();
    let query = query();
    for (client_id, nonce, target) in [
        ("x509_san_dns:other.example", NONCE, target()),
        (CLIENT_ID, "another nonce", target()),
        (CLIENT_ID, NONCE, ResponseTarget::new("https://other.example/post")),
        (
            CLIENT_ID,
            NONCE,
            target().with_encryption_key(EcdhKey::generate().unwrap().public_jwk()),
        ),
    ] {
        assert_device_signature_refused(
            validator
                .validate_vp_token_sent_to(&query, &vp_token, client_id, nonce, &target)
                .await,
        );
    }
}

#[tokio::test]
async fn an_encrypted_response_is_bound_to_the_key_of_the_verifier() {
    let device = device().await;
    let mdoc = builder(&device, DOC_TYPE).sign(&issuer()).await.unwrap();
    let encrypted = || target().with_encryption_key(EcdhKey::generate().unwrap().public_jwk());
    let target = encrypted();
    let vp_token = vp_token(&[presentation(document(mdoc, &device, &target).await)]);
    let validator = validator();
    let validate = async |target| {
        validator
            .validate_vp_token_sent_to(&query(), &vp_token, CLIENT_ID, NONCE, target)
            .await
    };
    validate(&target).await.unwrap();
    assert_device_signature_refused(validate(&encrypted()).await);
}

#[tokio::test]
async fn a_presentation_by_another_device_is_refused() {
    let holder = device().await;
    let thief = device().await;
    let mdoc = builder(&holder, DOC_TYPE).sign(&issuer()).await.unwrap();
    let stolen = vp_token(&[presentation(document(mdoc, &thief, &target()).await)]);
    assert_device_signature_refused(validate(&query(), &stolen).await);

    // Without holder binding, what the issuer signed is all that counts.
    let unbound = query_with("require_cryptographic_holder_binding", json!(false));
    validate(&unbound, &stolen).await.unwrap();
}

#[tokio::test]
async fn holder_binding_needs_the_response_target() {
    let vp_token = answer().await;
    let result = validator()
        .validate_vp_token(&query(), &vp_token, CLIENT_ID, NONCE)
        .await;
    assert!(
        matches!(result, Err(VpTokenValidationError::MissingResponseTarget)),
        "{result:?}"
    );

    let unbound = query_with("require_cryptographic_holder_binding", json!(false));
    validator()
        .validate_vp_token(&unbound, &vp_token, CLIENT_ID, NONCE)
        .await
        .unwrap();
}

#[tokio::test]
async fn an_mdoc_of_another_document_type_is_refused() {
    let device = device().await;
    let mdoc = builder(&device, "org.example.other").sign(&issuer()).await.unwrap();
    let vp_token = vp_token(&[presentation(document(mdoc, &device, &target()).await)]);
    for holder_binding in [true, false] {
        let query = query_with("require_cryptographic_holder_binding", json!(holder_binding));
        let result = validate(&query, &vp_token).await;
        assert!(
            matches!(
                result,
                Err(VpTokenValidationError::MdocValidation(
                    MdocValidationError::DocType { .. }
                ))
            ),
            "{result:?}"
        );
    }
}

#[tokio::test]
async fn an_untrusted_issuer_is_refused() {
    let validator = VpTokenValidator::new(X509Resolver::from_pem(OTHER_ROOT).unwrap(), FirstRevoked);
    let result = validator
        .validate_vp_token_sent_to(&query(), &answer().await, CLIENT_ID, NONCE, &target())
        .await;
    assert!(
        matches!(
            result,
            Err(VpTokenValidationError::MdocValidation(
                MdocValidationError::KeyResolution(_)
            ))
        ),
        "{result:?}"
    );
}

#[tokio::test]
async fn a_revoked_mdoc_is_refused() {
    let device = device().await;
    for (index, valid) in [(0, true), (1, false)] {
        let mdoc = builder(&device, DOC_TYPE)
            .with_status(&StatusListRef::new("https://issuer.example/status/1", index))
            .sign(&issuer())
            .await
            .unwrap();
        let vp_token = vp_token(&[presentation(document(mdoc, &device, &target()).await)]);
        assert_eq!(validate(&query(), &vp_token).await.is_ok(), valid, "{index}");
    }
}

#[tokio::test]
async fn requested_data_elements_have_to_be_there() {
    let vp_token = answer().await;
    for (claims, satisfied) in [
        (json!([{ "path": ["org.iso.7367.1", "vehicle_holder"] }]), true),
        (
            json!([{ "path": ["org.iso.7367.1", "vehicle_holder"], "values": ["Martin Doe"] }]),
            true,
        ),
        (
            json!([{ "path": ["org.iso.7367.1", "vehicle_holder"], "values": ["Jane Doe"] }]),
            false,
        ),
        // In the mdoc, but not disclosed.
        (json!([{ "path": ["org.iso.7367.1", "registration_number"] }]), false),
        (json!([{ "path": ["org.example.other", "vehicle_holder"] }]), false),
    ] {
        let result = validate(&query_with("claims", claims.clone()), &vp_token).await;
        match result {
            Ok(_) => assert!(satisfied, "{claims}"),
            Err(VpTokenValidationError::DcqlEvaluationFailed) => assert!(!satisfied, "{claims}"),
            Err(error) => panic!("{claims}: {error}"),
        }
    }
}

#[tokio::test]
async fn several_mdocs_need_multiple() {
    let device = device().await;
    let mdoc = builder(&device, DOC_TYPE).sign(&issuer()).await.unwrap();
    let document = document(mdoc, &device, &target()).await;
    let in_two_responses = vp_token(&[presentation(document.clone()), presentation(document.clone())]);
    let in_one_response = vp_token(&[DeviceResponse::new(vec![document.clone(), document]).to_base64url()]);
    for vp_token in [in_two_responses, in_one_response] {
        assert!(validate(&query(), &vp_token).await.is_err());
        let decoded = validate(&query_with("multiple", json!(true)), &vp_token).await.unwrap();
        assert_eq!(decoded.decoded_presentations().values().next().unwrap().len(), 2);
    }
}

#[tokio::test]
async fn a_response_that_is_empty_or_not_ok_is_refused() {
    let empty = vp_token(&[DeviceResponse::new(vec![]).to_base64url()]);
    let result = validate(&query(), &empty).await;
    assert!(
        matches!(result, Err(VpTokenValidationError::EmptyDecodedCredentials)),
        "{result:?}"
    );

    let failed = Value::Map(vec![("version".into(), "1.0".into()), ("status".into(), 10_u64.into())]);
    let failed = DeviceResponse::from_cbor(&failed.to_vec()).unwrap().to_base64url();
    let result = validate(&query(), &vp_token(&[failed])).await;
    assert!(
        matches!(result, Err(VpTokenValidationError::MdocResponseStatus(10))),
        "{result:?}"
    );

    for not_a_response in ["", "e30", "eyJhbGciOiJFUzI1NiJ9.e30.c2ln"] {
        let result = validate(&query(), &vp_token(&[not_a_response.to_owned()])).await;
        assert!(
            matches!(result, Err(VpTokenValidationError::MdocParsing(_))),
            "{result:?}"
        );
    }
}
