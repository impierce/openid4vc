//! SIOPv2 and OpenID4VP with ML-DSA (RFC 9964): the Request Object of the relying party, the algorithm the provider
//! answers with, its ID Token and its VP Token. The keys are named by `kid` and resolved by the subjects, since
//! `did:key` and `did:jwk` hold no ML-DSA key.
// `jwt_vc_json` is the VCDM 1.1 JWT format (OID4VP 1.0, Appendix B.1).
#![allow(deprecated)]

use identity_kit::{
    did::Did,
    resolver::{KeyReference, KeyResolutionError, KeyResolver, KeyRole},
    vc::{
        Jwt, Presentation,
        validation::{CredentialStatus, StatusCheck, StatusError, TimeOptions},
    },
};
use oid4vc_core::{
    DidMethod, SubjectSyntaxType,
    authorization_request::{AuthorizationRequest, ByValue, Object},
    authorization_response::AuthorizationResponse,
    client_metadata::ClientMetadataResource,
    jwt::{self, AlgorithmName, Jwk, JwsAlgorithm, JwsHeader},
    scope::{Scope, ScopeValue},
    test_utils::KeyStoreSubject,
};
use oid4vc_manager::{ProviderManager, RelyingPartyManager};
use oid4vci::VerifiableCredentialJwt;
use oid4vp::{
    authorization_request::{
        AlgValues, ClientId, ClientMetadataParameters as Oid4vpClientMetadata, JwtVcJsonParameters, VpFormatsSupported,
    },
    dcql::dcql_query::{CredentialQueryId, DcqlQuery},
    oid4vp::OID4VP,
    token::{
        verifiable_presentation_jwt::VerifiablePresentationJwt, vp_token::Presentations,
        vp_token_builder::VpTokenBuilder, vp_token_validator::VpTokenValidator,
    },
};
use siopv2::{authorization_request::ClientMetadataParameters, siopv2::SIOPv2};
use std::{collections::HashMap, str::FromStr, sync::Arc};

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
                id_token_signed_response_alg: id_token_signed_response_alg.map(AlgorithmName::from),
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
        assert_eq!(
            extension
                .id_token_signed_response_alg
                .as_ref()
                .and_then(AlgorithmName::algorithm),
            Some(algorithm)
        );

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
            ("did:test:provider#key-1".to_string(), algorithm.to_string())
        );

        // The relying party verifies it with the key its `kid` names.
        let validated = relying_party_manager
            .validate_response(&authorization_request, &authorization_response)
            .await
            .unwrap();
        assert_eq!(validated.rfc7519_claims.iss.as_deref(), Some(PROVIDER));
        assert_eq!(validated.rfc7519_claims.aud.as_deref(), Some(RELYING_PARTY));
        assert_eq!(validated.nonce.as_deref(), Some("n-0S6_WzA2Mj"));

        authorization_response.extension.id_token = with_tampered_signature(&id_token);
        let error = relying_party_manager
            .validate_response(&authorization_request, &authorization_response)
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("signature verification failed"),
            "{error:#}"
        );
    }
}

/// A Request Object or an ID Token whose header names another algorithm than the key that signed it has is refused,
/// also when the signature is one of that key over exactly that JWT and the verifying side takes both algorithms.
#[tokio::test]
async fn a_signature_presented_under_another_algorithm_is_refused() {
    let both = || vec![JwsAlgorithm::ES256, JwsAlgorithm::MlDsa65];
    let (ml_dsa_relying_party, ml_dsa_provider) = parties(JwsAlgorithm::MlDsa65).await;
    let (es256_relying_party, es256_provider) = parties(JwsAlgorithm::ES256).await;
    // What is wrong with a JWT of the algorithm `claimed` when the key the verifying side resolves is one of
    // `resolved`: the key is not one of the algorithm, or it is and the signature is not one of the algorithm.
    let refusals = |claimed: JwsAlgorithm, resolved: JwsAlgorithm| match (claimed, resolved) {
        // An ML-DSA signature that starts with the tag of a DER SEQUENCE, as one in 256 does, is refused as DER.
        (JwsAlgorithm::ES256, JwsAlgorithm::ES256) => vec![
            "signature is 3309 bytes, expected 64".to_string(),
            "ECDSA signature appears to be DER-encoded".to_string(),
        ],
        (JwsAlgorithm::MlDsa65, JwsAlgorithm::MlDsa65) => vec!["signature is 64 bytes, expected 3309".to_string()],
        _ => vec![format!("The key is not one {claimed} signs with.")],
    };
    let is_refusal = |error: String, claimed: JwsAlgorithm, resolved: JwsAlgorithm| {
        refusals(claimed, resolved)
            .iter()
            .any(|refusal| error.contains(refusal))
    };

    // The Request Object of the relying party.
    let claims = serde_json::to_value(siopv2_request(None)).unwrap();
    let request_object = async |relying_party: &KeyStoreSubject, claimed: JwsAlgorithm| {
        let header = serde_json::json!({
            "alg": claimed, "typ": "oauth-authz-req+jwt", "kid": "did:test:relying-party#key-1"
        });
        by_value(relying_party.sign_as_is(&header, &claims).await.unwrap())
    };
    let provider_manager =
        |provider: &Arc<KeyStoreSubject>| ProviderManager::new(provider.clone(), vec!["did:test"], both()).unwrap();
    // The controls: signed this way under the algorithm of the key, the Request Objects are verified.
    for (relying_party, provider) in [
        (&ml_dsa_relying_party, &ml_dsa_provider),
        (&es256_relying_party, &es256_provider),
    ] {
        let request = request_object(relying_party, relying_party.algorithm()).await;
        provider_manager(provider).validate_request(request).await.unwrap();
    }
    // An ML-DSA signature as ES256 and an ES256 signature as ML-DSA-65, each verified with the key of either
    // relying party.
    for (relying_party, claimed) in [
        (&ml_dsa_relying_party, JwsAlgorithm::ES256),
        (&es256_relying_party, JwsAlgorithm::MlDsa65),
    ] {
        let request = request_object(relying_party, claimed).await;
        for (provider, resolved) in [
            (&ml_dsa_provider, JwsAlgorithm::MlDsa65),
            (&es256_provider, JwsAlgorithm::ES256),
        ] {
            let error = provider_manager(provider)
                .validate_request(request.clone())
                .await
                .unwrap_err();
            assert!(
                is_refusal(format!("{error:#}"), claimed, resolved),
                "{claimed} with a key of {resolved}: {error:#}"
            );
        }
    }

    // The ID Token of the provider.
    let relying_party_manager = |relying_party: &Arc<KeyStoreSubject>| {
        RelyingPartyManager::new(relying_party.clone(), "did:test", both()).unwrap()
    };
    let response = async |provider: &Arc<KeyStoreSubject>| {
        ProviderManager::new(provider.clone(), vec!["did:test"], vec![provider.algorithm()])
            .unwrap()
            .generate_response(&siopv2_request(Some(provider.algorithm())), Default::default())
            .await
            .unwrap()
    };
    for (relying_party, provider, claimed) in [
        (&ml_dsa_relying_party, &ml_dsa_provider, JwsAlgorithm::ES256),
        (&es256_relying_party, &es256_provider, JwsAlgorithm::MlDsa65),
    ] {
        // The control: the ID Token as the provider wrote it, and its claims signed again under its algorithm.
        let mut response = response(provider).await;
        let id_token = relying_party_manager(relying_party)
            .validate_response(&siopv2_request(None), &response)
            .await
            .unwrap();
        let claims = serde_json::to_value(&id_token).unwrap();
        let signed_as = async |claimed: JwsAlgorithm| {
            let header = serde_json::json!({ "alg": claimed, "typ": "JWT", "kid": "did:test:provider#key-1" });
            provider.sign_as_is(&header, &claims).await.unwrap()
        };
        response.extension.id_token = signed_as(provider.algorithm()).await;
        relying_party_manager(relying_party)
            .validate_response(&siopv2_request(None), &response)
            .await
            .unwrap();

        // The same signature under the other algorithm, verified with the key of either provider.
        response.extension.id_token = signed_as(claimed).await;
        for (relying_party, resolved) in [
            (&ml_dsa_relying_party, JwsAlgorithm::MlDsa65),
            (&es256_relying_party, JwsAlgorithm::ES256),
        ] {
            let error = relying_party_manager(relying_party)
                .validate_response(&siopv2_request(None), &response)
                .await
                .unwrap_err();
            assert!(
                is_refusal(format!("{error:#}"), claimed, resolved),
                "{claimed} with a key of {resolved}: {error:#}"
            );
        }
    }
}

/// A relying party takes an ID Token signed with one of its algorithms only, also when the token is signed correctly
/// with a key the relying party resolves.
#[tokio::test]
async fn the_relying_party_refuses_an_id_token_signed_with_an_algorithm_that_is_not_one_of_its_own() {
    for (own, signed_with) in [
        (JwsAlgorithm::MlDsa65, JwsAlgorithm::EdDSA),
        (JwsAlgorithm::MlDsa65, JwsAlgorithm::ES256),
        (JwsAlgorithm::MlDsa87, JwsAlgorithm::MlDsa44),
        (JwsAlgorithm::EdDSA, JwsAlgorithm::MlDsa65),
        (JwsAlgorithm::ES256, JwsAlgorithm::EdDSA),
    ] {
        let provider = Arc::new(KeyStoreSubject::new(PROVIDER, "key-1", signed_with).await.unwrap());
        let relying_party = Arc::new(
            KeyStoreSubject::new(RELYING_PARTY, "key-1", own)
                .await
                .unwrap()
                .knowing(&provider),
        );
        let response = ProviderManager::new(provider, vec!["did:test"], vec![signed_with])
            .unwrap()
            .generate_response(&siopv2_request(Some(signed_with)), Default::default())
            .await
            .unwrap();

        let error = RelyingPartyManager::new(relying_party.clone(), "did:test", vec![own])
            .unwrap()
            .validate_response(&siopv2_request(Some(signed_with)), &response)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("A JWT signed with {signed_with} is not accepted here.")
        );

        // The control: with the algorithm among its own, the relying party takes the same ID Token.
        let id_token = RelyingPartyManager::new(relying_party, "did:test", vec![own, signed_with])
            .unwrap()
            .validate_response(&siopv2_request(Some(signed_with)), &response)
            .await
            .unwrap();
        assert_eq!(id_token.rfc7519_claims.iss.as_deref(), Some(PROVIDER));
    }
}

/// A provider takes a Request Object signed with one of its algorithms only, or with one of those it is told to take
/// Request Objects in, also when the Request Object is signed correctly with a key the provider resolves.
#[tokio::test]
async fn the_provider_refuses_a_request_object_signed_with_an_algorithm_it_does_not_take() {
    for (own, signed_with) in [
        (JwsAlgorithm::MlDsa65, JwsAlgorithm::EdDSA),
        (JwsAlgorithm::MlDsa65, JwsAlgorithm::ES256),
        (JwsAlgorithm::MlDsa87, JwsAlgorithm::MlDsa44),
        (JwsAlgorithm::EdDSA, JwsAlgorithm::MlDsa65),
    ] {
        let relying_party = Arc::new(KeyStoreSubject::new(RELYING_PARTY, "key-1", signed_with).await.unwrap());
        let provider = Arc::new(
            KeyStoreSubject::new(PROVIDER, "key-1", own)
                .await
                .unwrap()
                .knowing(&relying_party),
        );
        let request = by_value(
            RelyingPartyManager::new(relying_party, "did:test", vec![signed_with])
                .unwrap()
                .encode(&siopv2_request(None))
                .await
                .unwrap(),
        );
        let provider_manager = || ProviderManager::new(provider.clone(), vec!["did:test"], vec![own]).unwrap();

        let error = provider_manager().validate_request(request.clone()).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("A JWT signed with {signed_with} is not accepted here.")
        );

        // The control: told to take Request Objects signed with it, the provider takes the same one.
        provider_manager()
            .with_request_object_algorithms(vec![signed_with])
            .validate_request(request)
            .await
            .unwrap();
    }
}

/// The keys of the subjects by the DID URL that names them, as a DID resolver would find them.
struct Keys(HashMap<String, Jwk>);

impl Keys {
    fn of(subjects: &[&KeyStoreSubject]) -> Self {
        Keys(
            subjects
                .iter()
                .map(|subject| (subject.key_id.clone(), subject.public_jwk().clone()))
                .collect(),
        )
    }
}

#[async_trait::async_trait]
impl KeyResolver for Keys {
    async fn resolve_key(&self, key: &KeyReference, _: KeyRole) -> Result<Jwk, KeyResolutionError> {
        let KeyReference::DidUrl(did_url) = key else {
            return Err(KeyResolutionError::unsupported(key));
        };
        self.0
            .get(&did_url.to_string())
            .cloned()
            .ok_or_else(|| KeyResolutionError::msg(format!("no key {did_url}")))
    }
}

/// A status check that finds every credential valid.
struct Valid;

#[async_trait::async_trait]
impl StatusCheck for Valid {
    async fn check(&self, _: CredentialStatus<'_>, _: TimeOptions) -> Result<(), StatusError> {
        Ok(())
    }
}

/// A `jwt_vc_json` credential of an issuer and the presentation of its holder, both signed with ML-DSA, in a VP Token
/// the verifier validates.
#[tokio::test]
async fn a_credential_and_its_presentation_are_signed_with_ml_dsa_and_verified() {
    const ISSUER: &str = "did:test:issuer";
    const NONCE: &str = "n-0S6_WzA2Mj";

    for algorithm in [JwsAlgorithm::MlDsa44, JwsAlgorithm::MlDsa65, JwsAlgorithm::MlDsa87] {
        let issuer = Arc::new(KeyStoreSubject::new(ISSUER, "key-1", algorithm).await.unwrap());
        let holder = Arc::new(KeyStoreSubject::new(PROVIDER, "key-1", algorithm).await.unwrap());
        let client_id = ClientId::from_str(&format!("decentralized_identifier:{RELYING_PARTY}")).unwrap();
        let dcql_query: DcqlQuery = serde_json::from_value(serde_json::json!({
            "credentials": [{
                "id": "credential",
                "format": "jwt_vc_json",
                "meta": { "type_values": [["VerifiableCredential", "PersonalInformation"]] },
                "claims": [{ "path": ["credentialSubject", "givenName"] }]
            }]
        }))
        .unwrap();
        let authorization_request = AuthorizationRequest::<Object<OID4VP>>::builder()
            .client_id(client_id.clone())
            .response_uri("https://client.example.org/cb".parse::<url::Url>().unwrap())
            .dcql_query(dcql_query.clone())
            .client_metadata(ClientMetadataResource::ClientMetadata {
                client_name: None,
                logo_uri: None,
                extension: Oid4vpClientMetadata {
                    vp_formats_supported: VpFormatsSupported {
                        jwt_vc_json: Some(JwtVcJsonParameters {
                            alg_values: Some(AlgValues::of([algorithm]).unwrap()),
                        }),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                other: Default::default(),
            })
            .response_mode("direct_post".to_string())
            .nonce(NONCE)
            .build()
            .unwrap();
        let provider_manager =
            ProviderManager::new(holder.clone(), vec!["did:test"], vec![JwsAlgorithm::EdDSA, algorithm]).unwrap();
        assert_eq!(
            provider_manager
                .get_matching_signing_algorithm(&authorization_request)
                .await
                .unwrap(),
            algorithm
        );

        // The issuer signs the credential.
        let credential = VerifiableCredentialJwt::builder()
            .sub(PROVIDER)
            .iss(ISSUER)
            .iat(0)
            .nbf(0)
            .exp(9999999999i64)
            .verifiable_credential(serde_json::json!({
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiableCredential", "PersonalInformation"],
                "issuer": ISSUER,
                "credentialSubject": { "id": PROVIDER, "givenName": "Ferris" }
            }))
            .build()
            .unwrap();
        let header = || JwsHeader::new(algorithm).with_typ("JWT");
        let credential = jwt::encode(issuer.clone(), header(), &credential, "did:test")
            .await
            .unwrap();
        assert_eq!(
            jwt::extract_header(&credential).unwrap(),
            ("did:test:issuer#key-1".to_string(), algorithm.to_string())
        );

        // The holder signs the presentation of it, with the algorithm the verifier lists.
        let presentation_of = async |credential: &str| {
            let now = chrono::Utc::now().timestamp();
            let presentation = VerifiablePresentationJwt::builder()
                .iss(PROVIDER.to_string())
                .sub(PROVIDER.to_string())
                .aud(client_id.to_string())
                .nonce(NONCE.to_string())
                .exp(now + 600)
                .iat(now)
                .verifiable_presentation(
                    Presentation::new()
                        .with_holder(Did::parse(PROVIDER).unwrap())
                        .with_credential(Jwt::new(credential.to_string()).unwrap()),
                )
                .build()
                .unwrap();
            jwt::encode(holder.clone(), header(), &presentation, "did:test")
                .await
                .unwrap()
        };
        let response_with = async |presentation: String| -> AuthorizationResponse<OID4VP> {
            let vp_token = VpTokenBuilder::builder_dcql_query(dcql_query.clone())
                .add_presentations(
                    CredentialQueryId::try_new("credential").unwrap(),
                    Presentations::try_new(vec![presentation.into()]).unwrap(),
                )
                .build()
                .unwrap();
            provider_manager
                .generate_response(&authorization_request, vp_token)
                .await
                .unwrap()
        };
        let validate = async |response: AuthorizationResponse<OID4VP>| {
            VpTokenValidator::new(Keys::of(&[&issuer, &holder]), Valid)
                .validate_vp_token(
                    &dcql_query,
                    response.extension.vp_token().unwrap(),
                    &client_id.to_string(),
                    NONCE,
                )
                .await
        };

        let presentation = presentation_of(&credential).await;
        assert_eq!(
            jwt::extract_header(&presentation).unwrap(),
            ("did:test:provider#key-1".to_string(), algorithm.to_string())
        );
        validate(response_with(presentation.clone()).await).await.unwrap();

        // Neither a presentation nor a credential with another signature is valid.
        let error = validate(response_with(with_tampered_signature(&presentation)).await)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("signature"), "{error}");
        let of_tampered_credential = presentation_of(&with_tampered_signature(&credential)).await;
        let error = validate(response_with(of_tampered_credential).await).await.unwrap_err();
        assert!(error.to_string().contains("signature"), "{error}");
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
