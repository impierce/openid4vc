//! Requests the test server cannot answer: each gets an error response, and none a dropped connection.

use crate::common::local_http_client;
use oid4vc_core::{authentication::subject::SigningSubject, jwt::JwsAlgorithm, test_utils::KeyStoreSubject};
use oid4vc_manager::{
    managers::credential_issuer::CredentialIssuerManager, methods::key_method::KeySubject,
    servers::credential_issuer::Server, storage::Storage,
};
use oid4vci::{
    authorization_response::AuthorizationResponse,
    credential_issuer::{ProofKey, credential_configurations_supported::CredentialConfigurationsSupportedObject},
    credential_offer::{AuthorizationCode, PreAuthorizedCode},
    credential_response::CredentialResponse,
    token_request::TokenRequest,
    token_response::TokenResponse,
    wallet::PushedAuthorizationResponse,
};
use reqwest::{StatusCode, Url};
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc};

const CONFIGURATION: &str = "Configuration";

/// A storage that has a Credential Configuration and nothing else.
#[derive(Clone)]
struct EmptyStorage;

impl Storage for EmptyStorage {
    fn get_credential_configurations_supported(&self) -> HashMap<String, CredentialConfigurationsSupportedObject> {
        HashMap::from([(CONFIGURATION.to_string(), Default::default())])
    }
    fn get_pushed_authorization_response(&self) -> Option<PushedAuthorizationResponse> {
        None
    }
    fn get_authorization_response(&self) -> Option<AuthorizationResponse> {
        None
    }
    fn get_authorization_code(&self) -> Option<AuthorizationCode> {
        None
    }
    fn get_pre_authorized_code(&self) -> Option<PreAuthorizedCode> {
        None
    }
    fn get_token_response(&self, _token_request: TokenRequest) -> Option<TokenResponse> {
        None
    }
    fn get_credential_response(
        &self,
        _access_token: String,
        _credential_configuration_id: String,
        _proof_key: ProofKey,
        _issuer_did: Url,
        _subject: SigningSubject,
    ) -> Option<CredentialResponse> {
        None
    }
    fn get_state(&self) -> Option<String> {
        None
    }
    fn set_state(&mut self, _state: String) {}
}

/// A started Credential Issuer over an [`EmptyStorage`], whose Credential Configuration binds to a JWK.
async fn credential_issuer() -> Server<EmptyStorage> {
    let mut manager =
        CredentialIssuerManager::new(None, EmptyStorage, Arc::new(KeySubject::new().await.unwrap())).unwrap();
    for configuration in manager
        .credential_issuer
        .metadata
        .credential_configurations_supported
        .values_mut()
    {
        configuration.cryptographic_binding_methods_supported = vec!["jwk".to_string()];
    }
    let mut server = Server::setup(manager, None).unwrap().detached(true);
    server.start_server().await.unwrap();
    server
}

/// What the Credential Endpoint answers to a request with these members next to the Credential Configuration.
async fn request_credential(server: &Server<EmptyStorage>, proofs: Option<Value>) -> reqwest::Response {
    let mut request = json!({ "credential_configuration_id": CONFIGURATION });
    if let Some(proofs) = proofs {
        request["proofs"] = proofs;
    }
    let metadata = &server.credential_issuer_manager.credential_issuer.metadata;
    local_http_client()
        .post(metadata.credential_endpoint.clone())
        .bearer_auth("any")
        .json(&request)
        .send()
        .await
        .unwrap()
}

/// `invalid_proof` is the error for a missing `proofs` parameter (OpenID4VCI 1.0, Section 8.3.1.2).
#[tokio::test]
async fn a_credential_request_without_proofs_is_an_invalid_proof() {
    let server = credential_issuer().await;

    let response = request_credential(&server, None).await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        response.json::<Value>().await.unwrap(),
        json!({ "error": "invalid_proof" })
    );
}

#[tokio::test]
async fn a_storage_without_an_answer_is_a_server_error() {
    let server = credential_issuer().await;
    let issuer_url = server.credential_issuer_manager.credential_issuer_url().unwrap();
    let client = local_http_client();

    let par = client
        .post(issuer_url.join("/par").unwrap())
        .form(&[("client_id", "any")]);
    assert_eq!(
        par.send().await.unwrap().status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "par"
    );

    let authorize = client.get(issuer_url.join("/authorize?client_id=any").unwrap());
    assert_eq!(
        authorize.send().await.unwrap().status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "authorize"
    );

    let subject = KeyStoreSubject::new("did:test:wallet", "key-1", JwsAlgorithm::EdDSA)
        .await
        .unwrap();
    let mut jwk = serde_json::to_value(subject.public_jwk()).unwrap();
    jwk.as_object_mut()
        .unwrap()
        .retain(|name, _| ["kty", "crv", "x"].contains(&name.as_str()));
    let header = json!({ "alg": "EdDSA", "typ": "openid4vci-proof+jwt", "jwk": jwk });
    let claims = json!({ "aud": issuer_url, "iat": 1_701_960_444, "nonce": "any" });
    let proof = subject
        .sign_text(&header.to_string(), &claims.to_string())
        .await
        .unwrap();
    let response = request_credential(&server, Some(json!({ "jwt": [proof] }))).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR, "credential");
}
