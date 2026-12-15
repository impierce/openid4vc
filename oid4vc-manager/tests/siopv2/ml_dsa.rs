//! SIOPv2 with ML-DSA (RFC 9964): the Request Object of the relying party, the algorithm the provider answers with
//! and its ID Token. The keys are named by `kid` and resolved by the subjects, since `did:key` and `did:jwk` hold no
//! ML-DSA key.

use identity_kit::jose::JwsAlgorithm;
use oid4vc_core::{
    DidMethod, SubjectSyntaxType,
    authorization_request::{AuthorizationRequest, ByValue, Object},
    client_metadata::ClientMetadataResource,
    jwt,
    scope::{Scope, ScopeValue},
    test_utils::KeyStoreSubject,
};
use oid4vc_manager::{ProviderManager, RelyingPartyManager};
use oid4vp::{
    authorization_request::{
        AlgValues, ClientId, ClientMetadataParameters as Oid4vpClientMetadata, JwtVcJsonParameters, VpFormatsSupported,
    },
    dcql::dcql_query::DcqlQuery,
    oid4vp::OID4VP,
};
use siopv2::{authorization_request::ClientMetadataParameters, siopv2::SIOPv2};
use std::{str::FromStr, sync::Arc};

const RELYING_PARTY: &str = "did:test:relying-party";
const PROVIDER: &str = "did:test:provider";

/// A relying party and a provider with a key for `algorithm` each, resolving one another's.
async fn parties(algorithm: JwsAlgorithm) -> (Arc<KeyStoreSubject>, Arc<KeyStoreSubject>) {
    let relying_party = KeyStoreSubject::new(RELYING_PARTY, "key-1", algorithm).await.unwrap();
    let provider = KeyStoreSubject::new(PROVIDER, "key-1", algorithm)
        .await
        .unwrap()
        .knowing(&relying_party);
    let relying_party = relying_party.knowing(&provider);
    (Arc::new(relying_party), Arc::new(provider))
}

/// A SIOPv2 request of [`RELYING_PARTY`] asking for an ID Token signed with `id_token_signed_response_alg`.
fn siopv2_request(id_token_signed_response_alg: Option<JwsAlgorithm>) -> AuthorizationRequest<Object<SIOPv2>> {
    AuthorizationRequest::<Object<SIOPv2>>::builder()
        .client_id(RELYING_PARTY)
        .scope(Scope::from(vec![ScopeValue::OpenId]))
        .redirect_uri("https://client.example.org/cb".parse::<url::Url>().unwrap())
        .response_mode("direct_post".to_string())
        .client_metadata(ClientMetadataResource::ClientMetadata {
            client_name: None,
            logo_uri: None,
            extension: ClientMetadataParameters {
                subject_syntax_types_supported: vec![SubjectSyntaxType::Did(DidMethod::from_str("did:test").unwrap())],
                id_token_signed_response_alg,
            },
            other: Default::default(),
        })
        .nonce("n-0S6_WzA2Mj".to_string())
        .build()
        .unwrap()
}

fn by_value(request_object: String) -> String {
    AuthorizationRequest::<ByValue> {
        custom_url_scheme: "openid".to_string(),
        body: ByValue {
            client_id: RELYING_PARTY.to_string(),
            request: request_object,
        },
    }
    .to_string()
}

/// `jwt` with one base64url character of its signature, and so some of its bits, changed.
fn with_tampered_signature(jwt: &str) -> String {
    let at = jwt.rfind('.').unwrap() + 100;
    let replacement = if &jwt[at..=at] == "A" { "B" } else { "A" };
    [&jwt[..at], replacement, &jwt[at + 1..]].concat()
}

#[tokio::test]
async fn a_request_object_and_an_id_token_are_signed_with_ml_dsa_and_verified() {
    for algorithm in [JwsAlgorithm::MlDsa44, JwsAlgorithm::MlDsa65, JwsAlgorithm::MlDsa87] {
        let (relying_party, provider) = parties(algorithm).await;
        let relying_party_manager = RelyingPartyManager::new(relying_party, "did:test", vec![algorithm]).unwrap();
        // The provider prefers EdDSA; the relying party asks for the ML-DSA algorithm.
        let provider_manager =
            ProviderManager::new(provider, vec!["did:test"], vec![JwsAlgorithm::EdDSA, algorithm]).unwrap();

        // The relying party signs its Request Object.
        let request_object = relying_party_manager
            .encode(&siopv2_request(Some(algorithm)))
            .await
            .unwrap();
        let header = serde_json::to_value(jwt::decode_header(&request_object).unwrap()).unwrap();
        assert_eq!(
            header,
            serde_json::json!({
                "alg": algorithm.as_str(), "typ": "oauth-authz-req+jwt", "kid": "did:test:relying-party#key-1"
            })
        );

        // The provider verifies it with the key its `kid` names.
        let error = provider_manager
            .validate_request(by_value(with_tampered_signature(&request_object)))
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("signature verification failed"),
            "{error:#}"
        );
        let authorization_request = provider_manager
            .validate_request(by_value(request_object))
            .await
            .unwrap();
        let authorization_request =
            AuthorizationRequest::<Object<SIOPv2>>::from_generic(&authorization_request).unwrap();
        let ClientMetadataResource::ClientMetadata { extension, .. } =
            &authorization_request.body.extension.client_metadata
        else {
            panic!("the request carries its client metadata by value");
        };
        assert_eq!(extension.id_token_signed_response_alg, Some(algorithm));

        // The provider answers with an ID Token signed with the algorithm the relying party asked for.
        assert_eq!(
            provider_manager
                .get_matching_signing_algorithm(&authorization_request)
                .await
                .unwrap(),
            algorithm
        );
        let mut authorization_response = provider_manager
            .generate_response(&authorization_request, Default::default())
            .await
            .unwrap();
        let id_token = authorization_response.extension.id_token.clone();
        assert_eq!(
            jwt::extract_header(&id_token).unwrap(),
            ("did:test:provider#key-1".to_string(), algorithm)
        );

        // The relying party verifies it with the key its `kid` names.
        #[allow(deprecated)]
        let validated = relying_party_manager
            .validate_response(&authorization_response)
            .await
            .unwrap();
        assert_eq!(validated.rfc7519_claims.iss.as_deref(), Some(PROVIDER));
        assert_eq!(validated.rfc7519_claims.aud.as_deref(), Some(RELYING_PARTY));
        assert_eq!(validated.nonce.as_deref(), Some("n-0S6_WzA2Mj"));

        authorization_response.extension.id_token = with_tampered_signature(&id_token);
        #[allow(deprecated)]
        let error = relying_party_manager
            .validate_response(&authorization_response)
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("signature verification failed"),
            "{error:#}"
        );
    }
}

/// A Request Object or an ID Token whose header names another algorithm than the key that signed it has is refused,
/// also when the signature is one of that key over exactly that JWT.
#[tokio::test]
async fn a_signature_presented_under_another_algorithm_is_refused() {
    let (ml_dsa_relying_party, ml_dsa_provider) = parties(JwsAlgorithm::MlDsa65).await;
    let (es256_relying_party, es256_provider) = parties(JwsAlgorithm::ES256).await;
    let claims = serde_json::to_value(siopv2_request(None)).unwrap();
    let request_object = async |relying_party: &KeyStoreSubject, claimed: &str| {
        let header = serde_json::json!({
            "alg": claimed, "typ": "oauth-authz-req+jwt", "kid": "did:test:relying-party#key-1"
        });
        by_value(relying_party.sign_as_is(&header, &claims).await.unwrap())
    };
    let provider_manager = |provider: &Arc<KeyStoreSubject>| {
        let algorithms = vec![JwsAlgorithm::ES256, JwsAlgorithm::MlDsa65];
        ProviderManager::new(provider.clone(), vec!["did:test"], algorithms).unwrap()
    };

    // The controls: signed this way under the algorithm of the key, the Request Objects are verified.
    for (relying_party, provider, algorithm) in [
        (&ml_dsa_relying_party, &ml_dsa_provider, "ML-DSA-65"),
        (&es256_relying_party, &es256_provider, "ES256"),
    ] {
        let request = request_object(relying_party, algorithm).await;
        assert!(
            provider_manager(provider).validate_request(request).await.is_ok(),
            "{algorithm}"
        );
    }

    // An ML-DSA signature as ES256 and an ES256 signature as ML-DSA-65, each verified with the key of either
    // relying party.
    let ml_dsa_as_es256 = request_object(&ml_dsa_relying_party, "ES256").await;
    let es256_as_ml_dsa = request_object(&es256_relying_party, "ML-DSA-65").await;
    for provider in [&ml_dsa_provider, &es256_provider] {
        let provider_manager = provider_manager(provider);
        for request in [&ml_dsa_as_es256, &es256_as_ml_dsa] {
            assert!(provider_manager.validate_request(request.clone()).await.is_err());
        }
    }
}

#[tokio::test]
async fn the_provider_takes_ml_dsa_when_the_relying_party_lists_it() {
    let (_, provider) = parties(JwsAlgorithm::MlDsa65).await;
    let preferring =
        |algorithms: Vec<JwsAlgorithm>| ProviderManager::new(provider.clone(), vec!["did:test"], algorithms).unwrap();
    let post_quantum_first = preferring(vec![JwsAlgorithm::MlDsa65, JwsAlgorithm::EdDSA]);
    let classical_only = preferring(vec![JwsAlgorithm::EdDSA, JwsAlgorithm::ES256]);

    // SIOPv2: `id_token_signed_response_alg` of the relying party's metadata.
    let asking_for_ml_dsa = siopv2_request(Some(JwsAlgorithm::MlDsa65));
    assert_eq!(
        post_quantum_first
            .get_matching_signing_algorithm(&asking_for_ml_dsa)
            .await
            .unwrap(),
        JwsAlgorithm::MlDsa65
    );
    assert!(
        classical_only
            .get_matching_signing_algorithm(&asking_for_ml_dsa)
            .await
            .is_err()
    );
    // Another parameter set is another algorithm.
    assert!(
        post_quantum_first
            .get_matching_signing_algorithm(&siopv2_request(Some(JwsAlgorithm::MlDsa87)))
            .await
            .is_err()
    );
    // A relying party that names none gets the default, not the provider's first choice.
    assert_eq!(
        post_quantum_first
            .get_matching_signing_algorithm(&siopv2_request(None))
            .await
            .unwrap(),
        JwsAlgorithm::EdDSA
    );

    // OpenID4VP: the `alg_values` of the relying party's `vp_formats_supported`.
    let oid4vp_request = |alg_values: &str| {
        let vp_formats_supported = VpFormatsSupported {
            jwt_vc_json: Some(JwtVcJsonParameters {
                alg_values: Some(serde_json::from_str::<AlgValues>(alg_values).unwrap()),
            }),
            ..Default::default()
        };
        let dcql_query: DcqlQuery = serde_json::from_value(serde_json::json!({
            "credentials": [{
                "id": "credential",
                "format": "jwt_vc_json",
                "meta": { "type_values": [["VerifiableCredential"]] }
            }]
        }))
        .unwrap();
        AuthorizationRequest::<Object<OID4VP>>::builder()
            .client_id(ClientId::from_str(&format!("decentralized_identifier:{RELYING_PARTY}")).unwrap())
            .response_uri("https://client.example.org/cb".parse::<url::Url>().unwrap())
            .dcql_query(dcql_query)
            .client_metadata(ClientMetadataResource::ClientMetadata {
                client_name: None,
                logo_uri: None,
                extension: Oid4vpClientMetadata {
                    vp_formats_supported,
                    ..Default::default()
                },
                other: Default::default(),
            })
            .response_mode("direct_post".to_string())
            .nonce("n-0S6_WzA2Mj")
            .build()
            .unwrap()
    };
    assert_eq!(
        post_quantum_first
            .get_matching_signing_algorithm(&oid4vp_request(r#"["ES256","ML-DSA-65","EdDSA"]"#))
            .await
            .unwrap(),
        JwsAlgorithm::MlDsa65
    );
    assert_eq!(
        post_quantum_first
            .get_matching_signing_algorithm(&oid4vp_request(r#"["ES256","EdDSA"]"#))
            .await
            .unwrap(),
        JwsAlgorithm::EdDSA
    );
    assert!(
        classical_only
            .get_matching_signing_algorithm(&oid4vp_request(r#"["ML-DSA-65"]"#))
            .await
            .is_err()
    );
}
