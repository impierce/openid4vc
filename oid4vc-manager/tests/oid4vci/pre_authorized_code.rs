use crate::common::{get_jwt_claims, local_http_client, memory_storage::MemoryStorage};
use identity_kit::jose::JwsAlgorithm;
use oid4vc_core::{Sign, Subject, Verify, test_utils::KeyStoreSubject};
use oid4vc_manager::storage::Storage;
use oid4vc_manager::{
    managers::credential_issuer::CredentialIssuerManager, methods::key_method::KeySubject,
    servers::credential_issuer::Server,
};
use oid4vci::credential_offer::CredentialConfigurationIds;
use oid4vci::{
    Wallet,
    credential_issuer::credential_configurations_supported::AlgIdentifier,
    credential_offer::{CredentialOffer, CredentialOfferParameters, Grants},
    credential_response::{CredentialResponse, CredentialResponseType},
    notification_request::NotificationEvent,
    proof::ProofType,
    token_request::TokenRequest,
};
use std::sync::Arc;

#[rstest::rstest]
#[case(false, false)]
#[case(false, true)]
#[case(true, false)]
#[case(true, true)]
#[tokio::test]
async fn test_pre_authorized_code_flow(#[case] batch: bool, #[case] by_reference: bool) {
    // Setup the credential issuer.
    let mut credential_issuer = Server::<_>::setup(
        CredentialIssuerManager::new(None, MemoryStorage, Arc::new(KeySubject::new().await.unwrap())).unwrap(),
        None,
    )
    .unwrap()
    .detached(true);
    credential_issuer.start_server().await.unwrap();

    // Create a new subject.
    let subject = KeySubject::new().await.unwrap();

    // The credential is bound to the DID whose key signed the proof: the proof names it by a DID URL in `kid`.
    let subject_did = subject.identifier("did:key", JwsAlgorithm::EdDSA).await.unwrap();

    // Create a new wallet.
    let wallet: Wallet = Wallet::new(Arc::new(subject), vec!["did:key"], vec![JwsAlgorithm::EdDSA])
        .unwrap()
        .with_http_client(local_http_client());

    // Get the credential offer url.
    let credential_offer_query = credential_issuer
        .credential_issuer_manager
        .credential_offer_query(by_reference)
        .unwrap();

    // Parse the credential offer url.
    let mut credential_offer: CredentialOfferParameters = match credential_offer_query.parse().unwrap() {
        CredentialOffer::CredentialOffer(credential_offer) => *credential_offer,
        CredentialOffer::CredentialOfferUri(credential_offer_uri) => {
            wallet.get_credential_offer(credential_offer_uri).await.unwrap()
        }
    };
    // The credential offer contains a credential issuer url.
    let credential_issuer_url = credential_offer.credential_issuer.url();

    // Get the authorization server metadata.
    let authorization_server_metadata = wallet
        .get_authorization_server_metadata(credential_issuer_url.clone())
        .await
        .unwrap();

    assert_eq!(
        authorization_server_metadata.pre_authorized_grant_anonymous_access_supported,
        Some(true)
    );

    // Get the credential issuer metadata.
    let credential_issuer_metadata = wallet
        .get_credential_issuer_metadata(credential_issuer_url.clone())
        .await
        .unwrap();

    // Create a token request with grant_type `pre_authorized_code`.
    let token_request = match credential_offer.grants {
        Some(Grants {
            pre_authorized_code, ..
        }) => TokenRequest::PreAuthorizedCode {
            pre_authorized_code: pre_authorized_code.unwrap().pre_authorized_code,
            tx_code: Some("493536".to_string()),
            authorization_details: None,
        },
        None => unreachable!(),
    };

    // Get an access token.
    let token_response = wallet
        .get_access_token(authorization_server_metadata.token_endpoint.unwrap(), token_request)
        .await
        .unwrap();

    // Sort the credential_configuration_ids for predictable testing.
    let mut ids = credential_offer.credential_configuration_ids.into_inner();
    ids.sort();
    credential_offer.credential_configuration_ids =
        CredentialConfigurationIds::try_new(ids).expect("validated as non-empty");

    // The credential offer contains two credential_configuration_ids which are supported by the credential issuer.
    let credentials: Vec<_> = credential_offer
        .credential_configuration_ids
        .iter()
        .map(|credential| {
            credential_issuer_metadata
                .credential_configurations_supported
                .get(credential)
                .unwrap()
                .clone()
        })
        .collect();

    if !batch {
        let drivers_license_credential_format = credentials.last().unwrap().clone();

        // Get the credential.
        let credential_response: CredentialResponse = wallet
            .get_credential(
                credential_issuer_metadata,
                &token_response,
                None,
                credential_offer.credential_configuration_ids.first().unwrap().clone(),
                &drivers_license_credential_format,
                true,
            )
            .await
            .unwrap();

        let credential = match credential_response.credential {
            CredentialResponseType::Immediate { credentials, .. } => {
                serde_json::json!(credentials.first().unwrap().credential)
            }
            _ => unreachable!("Deferred Credential Response is not supported"),
        };

        // Decode the JWT without performing validation
        let claims = get_jwt_claims(&credential);
        assert_eq!(claims["sub"], serde_json::json!(subject_did));
        assert!(claims.get("cnf").is_none());

        // Check the credential.
        assert_eq!(
            claims["vc"],
            serde_json::json!({
                "@context": [
                    "https://www.w3.org/2018/credentials/v1",
                    "https://www.w3.org/2018/credentials/examples/v1"
                ],
                "id": "DriverLicense_JWT",
                "type": [
                    "VerifiableCredential",
                    "DriverLicenseCredential"
                ],
                "issuer": credential_issuer_url,
                "issuanceDate": "2022-08-15T09:30:00Z",
                "expirationDate": "2027-08-15T23:59:59Z",
                "credentialSubject": {
                    "id": subject_did,
                    "licenseClass": "Class C",
                    "issuedBy": "California",
                    "validity": "Valid"
                }
            })
        );

        let notification_endpoint = credential_issuer_url.join("/notification").unwrap();
        let notification_id = "test-test-test".to_string();
        let access_token = token_response.access_token.clone();
        let event = NotificationEvent::CredentialAccepted;
        let event_description = None;

        assert!(
            wallet
                .send_notification_request(
                    notification_endpoint,
                    notification_id,
                    access_token,
                    event,
                    event_description,
                )
                .await
                .is_ok()
        );
    } else if batch {
        let mut credentials = credentials.into_iter();
        let mut credential_configuration_ids = credential_offer.credential_configuration_ids.into_inner().into_iter();

        let drivers_license_credential = credentials.next().unwrap();
        let credential_configuration_id = credential_configuration_ids.next().unwrap();

        // Get the credential.
        let credential_response: CredentialResponse = wallet
            .get_credential(
                credential_issuer_metadata.clone(),
                &token_response,
                None,
                credential_configuration_id,
                &drivers_license_credential,
                true,
            )
            .await
            .unwrap();

        let credential = match credential_response.credential {
            CredentialResponseType::Immediate { credentials, .. } => {
                serde_json::json!(credentials.first().unwrap().credential)
            }
            _ => unreachable!("Deferred Credential Response is not supported"),
        };

        // Decode the JWT without performing validation
        let claims = get_jwt_claims(&credential);
        assert_eq!(claims["sub"], serde_json::json!(subject_did));
        assert!(claims.get("cnf").is_none());

        // Check the "DriverLicense_JWT" credential.
        assert_eq!(
            claims["vc"],
            serde_json::json!({
                "@context": [
                    "https://www.w3.org/2018/credentials/v1",
                    "https://www.w3.org/2018/credentials/examples/v1"
                ],
                "id": "DriverLicense_JWT",
                "type": [
                    "VerifiableCredential",
                    "DriverLicenseCredential"
                ],
                "issuer": credential_issuer_url,
                "issuanceDate": "2022-08-15T09:30:00Z",
                "expirationDate": "2027-08-15T23:59:59Z",
                "credentialSubject": {
                    "id": subject_did,
                    "licenseClass": "Class C",
                    "issuedBy": "California",
                    "validity": "Valid"
                }
            })
        );

        let university_degree_credential = credentials.next().unwrap();
        let credential_configuration_id = credential_configuration_ids.next().unwrap();

        // Get the credential.
        let credential_response: CredentialResponse = wallet
            .get_credential(
                credential_issuer_metadata,
                &token_response,
                None,
                credential_configuration_id,
                &university_degree_credential,
                true,
            )
            .await
            .unwrap();

        let credential = match credential_response.credential {
            CredentialResponseType::Immediate { credentials, .. } => {
                serde_json::json!(credentials.first().unwrap().credential)
            }
            _ => unreachable!("Deferred Credential Response is not supported"),
        };

        // Decode the JWT without performing validation
        let claims = get_jwt_claims(&credential);
        assert_eq!(claims["sub"], serde_json::json!(subject_did));
        assert!(claims.get("cnf").is_none());

        // Check the "UniversityDegree_JWT" credential.
        assert_eq!(
            claims["vc"],
            serde_json::json!({
                "@context": [
                    "https://www.w3.org/2018/credentials/v1",
                    "https://www.w3.org/2018/credentials/examples/v1"
                ],
                "id": "UniversityDegree_JWT",
                "type": [
                    "VerifiableCredential",
                    "PersonalInformation"
                ],
                "issuanceDate": "2022-01-01T00:00:00Z",
                "issuer": credential_issuer_url,
                "credentialSubject": {
                    "id": subject_did,
                    "givenName": "Ferris",
                    "familyName": "Crabman",
                    "email": "ferris.crabman@crabmail.com",
                    "birthdate": "1985-05-21"
                }
            })
        );
    }
}

/// A Credential Issuer that binds its credentials to a JWK, and to none of the Wallet's subject syntax types, is sent a
/// key proof that names the Wallet's key by `jwk`, and accepts it.
#[tokio::test]
async fn test_pre_authorized_code_flow_with_a_credential_issuer_binding_to_jwk() {
    let mut credential_issuer_manager =
        CredentialIssuerManager::new(None, MemoryStorage, Arc::new(KeySubject::new().await.unwrap())).unwrap();
    for credential_configuration in credential_issuer_manager
        .credential_issuer
        .metadata
        .credential_configurations_supported
        .values_mut()
    {
        credential_configuration.cryptographic_binding_methods_supported = vec!["jwk".to_string()];
    }
    let mut credential_issuer = Server::<_>::setup(credential_issuer_manager, None)
        .unwrap()
        .detached(true);
    credential_issuer.start_server().await.unwrap();

    let subject = Arc::new(KeySubject::new().await.unwrap());
    let wallet: Wallet = Wallet::new(subject.clone(), vec!["did:key"], vec![JwsAlgorithm::EdDSA])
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

    let credential_configuration_id = "DriverLicense_JWT".to_string();
    let credential_configuration =
        credential_issuer_metadata.credential_configurations_supported[&credential_configuration_id].clone();
    assert_eq!(
        credential_configuration.cryptographic_binding_methods_supported,
        ["jwk"]
    );

    let credential_response = wallet
        .get_credential(
            credential_issuer_metadata,
            &token_response,
            None,
            credential_configuration_id,
            &credential_configuration,
            true,
        )
        .await
        .unwrap();

    let CredentialResponseType::Immediate { credentials, .. } = credential_response.credential else {
        panic!("a deferred Credential Response");
    };
    assert_eq!(credentials.len(), 1);
    // The credential is bound to the key the proof carried, not to a DID: the issuer binds to none. That is the
    // Ed25519 key of the Wallet's `did:key`, with the public members of an `OKP` key.
    let claims = get_jwt_claims(&serde_json::json!(credentials[0].credential));
    let kid = subject.key_id("did:key", JwsAlgorithm::EdDSA).await.unwrap();
    let key = serde_json::to_value(subject.public_key(&kid).await.unwrap()).unwrap();
    assert_eq!(
        claims["cnf"],
        serde_json::json!({ "jwk": { "kty": "OKP", "crv": "Ed25519", "x": key["x"] } })
    );
    assert!(claims.get("sub").is_none());
    assert!(claims["vc"]["credentialSubject"].get("id").is_none());
}

/// Where a Wallet takes the Credential Configuration it signs its key proof for.
#[derive(Clone, Copy)]
enum ConfigurationFrom {
    /// The metadata the Credential Issuer serves, as a Wallet does.
    Metadata,
    /// The storage of the Credential Issuer, with EdDSA and ES256 among its algorithms whatever the metadata lists,
    /// and whether it lists the configuration at all: a proof in either reaches the Credential Endpoint.
    Storage,
}

/// The response of the Credential Endpoint of `credential_issuer_manager` to `wallet`, which asks for a
/// `DriverLicense_JWT` through the pre-authorized code flow.
async fn credential_response(
    credential_issuer_manager: CredentialIssuerManager<MemoryStorage>,
    wallet: Wallet,
    configuration_from: ConfigurationFrom,
) -> anyhow::Result<CredentialResponse> {
    let mut credential_issuer = Server::<_>::setup(credential_issuer_manager, None)
        .unwrap()
        .detached(true);
    credential_issuer.start_server().await.unwrap();
    let wallet = wallet.with_http_client(local_http_client());

    let credential_issuer_url = credential_issuer
        .credential_issuer_manager
        .credential_issuer_url()
        .unwrap();
    let authorization_server_metadata = wallet
        .get_authorization_server_metadata(credential_issuer_url.clone())
        .await
        .unwrap();
    let credential_issuer_metadata = wallet
        .get_credential_issuer_metadata(credential_issuer_url)
        .await
        .unwrap();
    let token_request = TokenRequest::PreAuthorizedCode {
        pre_authorized_code: MemoryStorage.get_pre_authorized_code().unwrap().pre_authorized_code,
        tx_code: Some("493536".to_string()),
        authorization_details: None,
    };
    let token_response = wallet
        .get_access_token(authorization_server_metadata.token_endpoint.unwrap(), token_request)
        .await
        .unwrap();

    let credential_configuration_id = "DriverLicense_JWT".to_string();
    let credential_configuration = match configuration_from {
        ConfigurationFrom::Metadata => {
            credential_issuer_metadata.credential_configurations_supported[&credential_configuration_id].clone()
        }
        ConfigurationFrom::Storage => {
            MemoryStorage.get_credential_configurations_supported()[&credential_configuration_id].clone()
        }
    };
    wallet
        .get_credential(
            credential_issuer_metadata,
            &token_response,
            None,
            credential_configuration_id,
            &credential_configuration,
            true,
        )
        .await
}

/// The response of the Credential Endpoint of `credential_issuer_manager` to a Wallet that signs its key proof with
/// EdDSA, whatever the metadata of the issuer lists.
async fn credential_for_an_eddsa_proof(
    credential_issuer_manager: CredentialIssuerManager<MemoryStorage>,
) -> anyhow::Result<CredentialResponse> {
    let wallet: Wallet = Wallet::new(
        Arc::new(KeySubject::new().await.unwrap()),
        vec!["did:key"],
        vec![JwsAlgorithm::EdDSA],
    )
    .unwrap();
    credential_response(credential_issuer_manager, wallet, ConfigurationFrom::Storage).await
}

/// A Wallet that prefers an algorithm the Credential Issuer does not take, and has another the issuer takes, signs
/// its key proof with the one the metadata lists and is issued the credential.
#[tokio::test]
async fn a_wallet_signs_its_proof_with_an_algorithm_the_metadata_lists_and_is_issued_the_credential() {
    // The issuer binds to a JWK, so the proof names the Wallet's ES256 key by `jwk`.
    let credential_issuer_manager = async |proof_signing_algorithms: Option<Vec<JwsAlgorithm>>| {
        let mut credential_issuer_manager =
            CredentialIssuerManager::new(None, MemoryStorage, Arc::new(KeySubject::new().await.unwrap())).unwrap();
        if let Some(proof_signing_algorithms) = proof_signing_algorithms {
            credential_issuer_manager =
                credential_issuer_manager.with_proof_signing_algorithms(proof_signing_algorithms);
        }
        for credential_configuration in credential_issuer_manager
            .credential_issuer
            .metadata
            .credential_configurations_supported
            .values_mut()
        {
            credential_configuration.cryptographic_binding_methods_supported = vec!["jwk".to_string()];
        }
        credential_issuer_manager
    };
    // A Wallet with an ES256 key that prefers EdDSA: its subject signs with ES256 only.
    let wallet = async || -> Wallet {
        let subject = KeyStoreSubject::new("did:test:wallet", "key-1", JwsAlgorithm::ES256)
            .await
            .unwrap();
        Wallet::new(
            Arc::new(subject),
            vec!["did:test"],
            vec![JwsAlgorithm::EdDSA, JwsAlgorithm::ES256],
        )
        .unwrap()
    };

    let credential_response = credential_response(
        credential_issuer_manager(Some(vec![JwsAlgorithm::ES256])).await,
        wallet().await,
        ConfigurationFrom::Metadata,
    )
    .await
    .unwrap();
    assert!(matches!(
        credential_response.credential,
        CredentialResponseType::Immediate { credentials, .. } if credentials.len() == 1
    ));

    // The control: from the metadata of an issuer that takes EdDSA too, this Wallet picks EdDSA, which its key does
    // not sign with.
    let error = credential_response_error(credential_issuer_manager(None).await, wallet().await).await;
    assert!(error.contains("The key is not a key EdDSA signs with"), "{error}");
}

/// The error a Wallet that takes its Credential Configuration from the metadata ends with.
async fn credential_response_error(
    credential_issuer_manager: CredentialIssuerManager<MemoryStorage>,
    wallet: Wallet,
) -> String {
    let error = credential_response(credential_issuer_manager, wallet, ConfigurationFrom::Metadata)
        .await
        .unwrap_err();
    format!("{error:#}")
}

/// The algorithms the metadata of `credential_issuer_manager` lists for `jwt` key proofs, by Credential
/// Configuration.
fn advertised_proof_algorithms(
    credential_issuer_manager: &CredentialIssuerManager<MemoryStorage>,
) -> Vec<(String, Vec<AlgIdentifier>)> {
    let mut advertised: Vec<_> = credential_issuer_manager
        .credential_issuer
        .metadata
        .credential_configurations_supported
        .iter()
        .map(|(id, configuration)| {
            let listed = &configuration.proof_types_supported[&ProofType::Jwt];
            (id.clone(), listed.proof_signing_alg_values_supported.clone())
        })
        .collect();
    advertised.sort_by(|(left, _), (right, _)| left.cmp(right));
    advertised
}

/// The metadata lists, for each Credential Configuration, the key proof algorithms the Credential Endpoint accepts:
/// the ones of the configuration that the issuer takes.
#[tokio::test]
async fn the_metadata_lists_the_proof_algorithms_the_issuer_takes() {
    let credential_issuer_manager =
        async || CredentialIssuerManager::new(None, MemoryStorage, Arc::new(KeySubject::new().await.unwrap())).unwrap();
    let listed = |algorithms: &[&str]| {
        let algorithms: Vec<_> = algorithms
            .iter()
            .map(|name| AlgIdentifier::String(name.to_string()))
            .collect();
        vec![
            ("DriverLicense_JWT".to_string(), algorithms.clone()),
            ("UniversityDegree_JWT".to_string(), algorithms),
        ]
    };

    // Both configurations of the storage list `EdDSA` and `ES256`, the algorithms an issuer takes unless told
    // otherwise.
    let by_default = credential_issuer_manager().await;
    assert_eq!(advertised_proof_algorithms(&by_default), listed(&["EdDSA", "ES256"]));

    for (taken, advertised) in [
        (vec![JwsAlgorithm::ES256], vec!["ES256"]),
        // In the order of the configuration, not of the issuer.
        (vec![JwsAlgorithm::ES256, JwsAlgorithm::EdDSA], vec!["EdDSA", "ES256"]),
        // An algorithm the configuration does not list is not added to it.
        (vec![JwsAlgorithm::MlDsa65, JwsAlgorithm::EdDSA], vec!["EdDSA"]),
        // With none in common, a configuration is in neither the metadata nor a Credential Offer.
        (vec![JwsAlgorithm::MlDsa65], vec![]),
        (vec![], vec![]),
    ] {
        let narrowed = credential_issuer_manager()
            .await
            .with_proof_signing_algorithms(taken.clone());
        let expected = if advertised.is_empty() {
            vec![]
        } else {
            listed(&advertised)
        };
        assert_eq!(advertised_proof_algorithms(&narrowed), expected, "{taken:?}");
        assert_eq!(narrowed.credential_offer().is_ok(), !advertised.is_empty(), "{taken:?}");
        assert_eq!(narrowed.proof_signing_algorithms, taken);

        // Set again, the list is taken from the storage again, not from what was narrowed before.
        let widened = narrowed.with_proof_signing_algorithms(vec![JwsAlgorithm::EdDSA, JwsAlgorithm::ES256]);
        assert_eq!(
            advertised_proof_algorithms(&widened),
            listed(&["EdDSA", "ES256"]),
            "{taken:?}"
        );
    }

    // What the Credential Issuer Metadata endpoint serves is that list.
    let mut credential_issuer = Server::<_>::setup(
        credential_issuer_manager()
            .await
            .with_proof_signing_algorithms(vec![JwsAlgorithm::ES256]),
        None,
    )
    .unwrap()
    .detached(true);
    credential_issuer.start_server().await.unwrap();
    let wallet: Wallet = Wallet::new(
        Arc::new(KeySubject::new().await.unwrap()),
        vec!["did:key"],
        vec![JwsAlgorithm::EdDSA],
    )
    .unwrap()
    .with_http_client(local_http_client());
    let credential_issuer_url = credential_issuer
        .credential_issuer_manager
        .credential_offer()
        .unwrap()
        .credential_issuer
        .url();
    let served = wallet
        .get_credential_issuer_metadata(credential_issuer_url)
        .await
        .unwrap();
    for configuration in served.credential_configurations_supported.values() {
        assert_eq!(
            configuration.proof_types_supported[&ProofType::Jwt].proof_signing_alg_values_supported,
            [AlgIdentifier::String("ES256".to_string())]
        );
    }
}

/// With every Credential Configuration left out of the metadata for having no key proof algorithm in common with the
/// Credential Issuer, there is no Credential Offer: the Credential Offer endpoint answers with an error instead of
/// failing the request.
#[tokio::test]
async fn the_credential_offer_endpoint_answers_with_an_error_when_no_configuration_is_left() {
    // Both configurations of the storage list `EdDSA` and `ES256` only.
    let credential_issuer_manager =
        CredentialIssuerManager::new(None, MemoryStorage, Arc::new(KeySubject::new().await.unwrap()))
            .unwrap()
            .with_proof_signing_algorithms(vec![JwsAlgorithm::MlDsa65]);
    assert!(credential_issuer_manager.credential_offer().is_err());
    let credential_offer_uri = credential_issuer_manager.credential_offer_uri().unwrap();

    let mut credential_issuer = Server::<_>::setup(credential_issuer_manager, None)
        .unwrap()
        .detached(true);
    credential_issuer.start_server().await.unwrap();

    let response = local_http_client()
        .get(credential_offer_uri.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        response.json::<String>().await.unwrap(),
        "No Credential Offer can be made"
    );

    // The server keeps serving: the Credential Issuer Metadata is still there, without configurations.
    let metadata_url = credential_offer_uri
        .join("/.well-known/openid-credential-issuer")
        .unwrap();
    let response = local_http_client().get(metadata_url).send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
}

/// The Credential Endpoint takes a key proof signed with one of the algorithms of the Credential Issuer only, also
/// for a Credential Configuration the metadata leaves out for having none of them.
#[tokio::test]
async fn the_credential_endpoint_refuses_a_proof_signed_with_an_algorithm_the_issuer_does_not_take() {
    let credential_issuer_manager =
        async || CredentialIssuerManager::new(None, MemoryStorage, Arc::new(KeySubject::new().await.unwrap())).unwrap();
    assert_eq!(
        credential_issuer_manager().await.proof_signing_algorithms,
        [JwsAlgorithm::EdDSA, JwsAlgorithm::ES256]
    );

    for other_algorithms in [vec![JwsAlgorithm::ES256], vec![JwsAlgorithm::MlDsa65], vec![]] {
        let credential_issuer_manager = credential_issuer_manager()
            .await
            .with_proof_signing_algorithms(other_algorithms.clone());
        assert!(
            credential_for_an_eddsa_proof(credential_issuer_manager).await.is_err(),
            "{other_algorithms:?}"
        );
    }

    // The control: the same proof for an issuer that takes EdDSA.
    let credential_issuer_manager = credential_issuer_manager()
        .await
        .with_proof_signing_algorithms(vec![JwsAlgorithm::MlDsa65, JwsAlgorithm::EdDSA]);
    let credential_response = credential_for_an_eddsa_proof(credential_issuer_manager).await.unwrap();
    assert!(matches!(
        credential_response.credential,
        CredentialResponseType::Immediate { credentials, .. } if credentials.len() == 1
    ));
}
