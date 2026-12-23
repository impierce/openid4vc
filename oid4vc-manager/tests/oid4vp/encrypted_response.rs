//! The Response Mode `direct_post.jwt` from request to decrypted response (OpenID4VP 1.0, Section 8.3.1).

use oid4vc_core::{
    authorization_request::{AuthorizationRequest, Object},
    authorization_response::AuthorizationResponse,
    client_metadata::ClientMetadataResource,
    jwt::{JwkSet, JwsAlgorithm},
    utils::form_urlencoded::from_form_urlencoded_string,
};
use oid4vc_manager::{ProviderManager, methods::key_method::KeySubject};
use oid4vp::{
    VpToken,
    authorization_request::{ClientId, ClientMetadataParameters},
    encryption::{DIRECT_POST_JWT, EcdhKey, ResponseEncryptionError},
    oid4vp::{AuthorizationResponseParameters, OID4VP},
};
use serde_json::json;
use std::sync::Arc;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

fn authorization_request(response_uri: &str, jwks: Option<JwkSet>) -> AuthorizationRequest<Object<OID4VP>> {
    AuthorizationRequest::<Object<OID4VP>>::builder()
        .client_id("decentralized_identifier:did:key:verifier".parse::<ClientId>().unwrap())
        .response_uri(response_uri.parse::<url::Url>().unwrap())
        .dcql_query(super::implicit::DCQL_QUERY.clone())
        .client_metadata(ClientMetadataResource::ClientMetadata {
            client_name: None,
            logo_uri: None,
            extension: ClientMetadataParameters {
                vp_formats_supported: serde_json::from_value(json!({ "jwt_vc_json": { "alg_values": ["EdDSA"] } }))
                    .unwrap(),
                encrypted_response_enc_values_supported: Some(
                    serde_json::from_value(json!(["A128GCM", "A256GCM"])).unwrap(),
                ),
                jwks,
            },
            other: Default::default(),
        })
        .response_mode(DIRECT_POST_JWT)
        .nonce("nonce")
        .state("state-1")
        .build()
        .unwrap()
}

async fn wallet() -> ProviderManager {
    // The mock server is on loopback over plain http, which the default client refuses. Building the default client
    // first installs the TLS provider a plain `reqwest::Client` needs.
    let _ = oid4vc_core::http_client();
    ProviderManager::new(
        Arc::new(KeySubject::new().await.unwrap()),
        vec!["did:key"],
        vec![JwsAlgorithm::EdDSA],
    )
    .unwrap()
    .with_http_client(reqwest::Client::new())
}

fn vp_token() -> VpToken {
    serde_json::from_value(json!({ "my_credential": ["eyJ.secret.presentation"] })).unwrap()
}

#[tokio::test]
async fn a_verifier_receives_and_decrypts_the_response_it_asked_for() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/post"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    // The Verifier generates a key for this request, and sends the request to the Wallet.
    let key = EcdhKey::generate().unwrap();
    let jwks = JwkSet {
        keys: vec![key.public_jwk().with_kid("request-1")],
    };
    let request = authorization_request(&format!("{}/post", server.uri()), Some(jwks));
    let request: AuthorizationRequest<Object<OID4VP>> = request.to_string().parse().unwrap();

    let wallet = wallet().await;
    let response = wallet.generate_response(&request, vp_token()).await.unwrap();
    assert!(wallet.send_response(&response).await.unwrap().is_success());

    let requests = server.received_requests().await.unwrap();
    let body = std::str::from_utf8(&requests[0].body).unwrap();
    let names: Vec<_> = url::form_urlencoded::parse(body.as_bytes())
        .map(|(name, _)| name.into_owned())
        .collect();
    assert_eq!(names, ["response"], "{body}");

    let received: AuthorizationResponse<OID4VP> = from_form_urlencoded_string(body).unwrap();
    let AuthorizationResponseParameters::Encrypted(encrypted) = received.extension else {
        panic!("the response is not encrypted");
    };
    assert_eq!(encrypted.kid().unwrap().as_deref(), Some("request-1"));
    let decrypted = encrypted.decrypt(&key).await.unwrap();
    assert_eq!(decrypted.state.as_deref(), Some("state-1"));
    assert_eq!(decrypted.extension.vp_token(), Some(&vp_token()));
}

#[tokio::test]
async fn a_wallet_that_cannot_encrypt_generates_no_response() {
    let request = authorization_request("https://verifier.example/post", None);
    let error = wallet()
        .await
        .generate_response(&request, vp_token())
        .await
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref(),
        Some(ResponseEncryptionError::MissingKeys)
    ));
}
