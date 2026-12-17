use crate::authorization_request::{
    AuthorizationRequestBuilder, AuthorizationRequestParameters, ClientMetadataParameters,
};
use crate::claims::StandardClaimsValues;
use crate::token::id_token::IdToken;
use chrono::{Duration, Utc};
use oid4vc_core::client_metadata::ClientMetadataResource;
use oid4vc_core::jwt::{JwsAlgorithm, JwsHeader};
use oid4vc_core::openid4vc_extension::{OpenID4VC, RequestHandle, ResponseHandle};
use oid4vc_core::{Subject, authorization_response::AuthorizationResponse, jwt, openid4vc_extension::Extension};
use oid4vc_core::{SubjectSyntaxType, Validator};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// This is the [`RequestHandle`] for the [`SIOPv2`] extension.
#[derive(Debug, PartialEq, Clone)]
pub struct RequestHandler {}
impl RequestHandle for RequestHandler {
    type Parameters = AuthorizationRequestParameters;
    type Builder = AuthorizationRequestBuilder;
}

/// This is the [`ResponseHandle`] for the [`SIOPv2`] extension.
#[derive(Debug, PartialEq, Clone)]
pub struct ResponseHandler {}
impl ResponseHandle for ResponseHandler {
    type Input = StandardClaimsValues;
    type Parameters = AuthorizationResponseParameters;
    type ResponseItem = IdToken;
}

/// This is the [`Extension`] implementation for the [`SIOPv2`] extension.
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct SIOPv2;
impl OpenID4VC for SIOPv2 {}
impl Extension for SIOPv2 {
    type RequestHandle = RequestHandler;
    type ResponseHandle = ResponseHandler;

    async fn generate_token(
        subject: Arc<dyn Subject>,
        client_id: &str,
        extension_parameters: &<Self::RequestHandle as RequestHandle>::Parameters,
        user_input: &<Self::ResponseHandle as ResponseHandle>::Input,
        subject_syntax_type: impl TryInto<SubjectSyntaxType>,
        signing_algorithm: impl TryInto<JwsAlgorithm>,
    ) -> anyhow::Result<Vec<String>> {
        let signing_algorithm = signing_algorithm
            .try_into()
            .map_err(|_| anyhow::anyhow!("Failed to convert the signing algorithm"))?;

        let subject_syntax_type_string = subject_syntax_type
            .try_into()
            .map_err(|_| anyhow::anyhow!("Failed to convert the subject syntax type"))?
            .to_string();

        let subject_identifier = subject
            .identifier(&subject_syntax_type_string, signing_algorithm)
            .await?;

        let id_token = IdToken::builder()
            .iss(subject_identifier.clone())
            .sub(subject_identifier)
            .aud(client_id)
            .nonce(extension_parameters.nonce.to_owned())
            // TODO: make this configurable.
            .exp((Utc::now() + Duration::minutes(10)).timestamp())
            .iat((Utc::now()).timestamp())
            .claims(user_input.clone())
            .build()?;

        let jwt = jwt::encode(
            subject.clone(),
            // `typ` as every ID Token of this library has had it.
            JwsHeader::new(signing_algorithm).with_typ("JWT"),
            id_token,
            &subject_syntax_type_string,
        )
        .await?;

        Ok(vec![jwt])
    }

    // TODO: combine this function with `get_relying_party_supported_syntax_types`.
    async fn get_relying_party_supported_algorithms(
        client: &reqwest_middleware::ClientWithMiddleware,
        authorization_request: &<Self::RequestHandle as RequestHandle>::Parameters,
    ) -> anyhow::Result<Vec<JwsAlgorithm>> {
        let client_metadata = match &authorization_request.client_metadata {
            // Fetch the client metadata from the given URI.
            ClientMetadataResource::ClientMetadataUri(client_metadata_uri) => {
                let metadata: serde_json::Value =
                    oid4vc_core::read_json(oid4vc_core::send_without_url(client.get(client_metadata_uri)).await?)
                        .await?;
                ClientMetadataResource::from_metadata(metadata)?
            }
            client_metadata => client_metadata.clone(),
        };

        match client_metadata {
            ClientMetadataResource::ClientMetadataUri(_) => {
                anyhow::bail!("The client metadata at `client_metadata_uri` is itself a `client_metadata_uri`")
            }
            ClientMetadataResource::ClientMetadata { extension, .. } => {
                match extension.id_token_signed_response_alg {
                    // An algorithm this library does not know is one the provider cannot sign with.
                    Some(alg) => Ok(alg.algorithm().into_iter().collect()),
                    // TODO: default to RS256
                    None => Ok(vec![JwsAlgorithm::EdDSA]),
                }
            }
        }
    }

    async fn get_relying_party_supported_syntax_types(
        client: &reqwest_middleware::ClientWithMiddleware,
        authorization_request: &<Self::RequestHandle as RequestHandle>::Parameters,
    ) -> anyhow::Result<Vec<SubjectSyntaxType>> {
        let client_metadata = match &authorization_request.client_metadata {
            // Fetch the client metadata from the given URI.
            ClientMetadataResource::ClientMetadataUri(client_metadata_uri) => {
                let metadata: serde_json::Value =
                    oid4vc_core::read_json(oid4vc_core::send_without_url(client.get(client_metadata_uri)).await?)
                        .await?;
                ClientMetadataResource::from_metadata(metadata)?
            }
            client_metadata => client_metadata.clone(),
        };

        match client_metadata {
            ClientMetadataResource::ClientMetadataUri(_) => {
                anyhow::bail!("The client metadata at `client_metadata_uri` is itself a `client_metadata_uri`")
            }
            ClientMetadataResource::ClientMetadata {
                extension:
                    ClientMetadataParameters {
                        subject_syntax_types_supported,
                        ..
                    },
                ..
            } => Ok(subject_syntax_types_supported),
        }
    }

    fn build_authorization_response(
        jwts: Vec<String>,
        _user_input: <Self::ResponseHandle as ResponseHandle>::Input,
        redirect_uri: String,
        state: Option<String>,
    ) -> anyhow::Result<AuthorizationResponse<Self>> {
        let extension = AuthorizationResponseParameters {
            id_token: jwts[0].to_string(),
        };

        Ok(AuthorizationResponse {
            redirect_uri,
            state,
            extension,
        })
    }

    async fn decode_authorization_response(
        validator: Validator,
        authorization_response: &AuthorizationResponse<Self>,
        accepted_algorithms: &[JwsAlgorithm],
    ) -> anyhow::Result<<Self::ResponseHandle as ResponseHandle>::ResponseItem> {
        let token = authorization_response.extension.id_token.clone();
        validator.decode(token, accepted_algorithms).await
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct AuthorizationResponseParameters {
    pub id_token: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// A client for the plain `http` mock server on loopback, which the default client refuses. Building the default
    /// client first installs the TLS provider a plain `reqwest::Client` needs.
    fn local_client() -> reqwest_middleware::ClientWithMiddleware {
        let _ = oid4vc_core::http_client();
        reqwest::Client::new().into()
    }

    /// A `client_metadata_uri` returns the RP metadata object itself (SIOPv2 Section 7.5), as `client_metadata`
    /// holds it inline.
    #[tokio::test]
    async fn client_metadata_uri_returns_the_metadata_object() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/client_metadata"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "subject_syntax_types_supported": ["did:key"],
                "id_token_signed_response_alg": "ES256"
            })))
            .mount(&server)
            .await;
        let parameters: AuthorizationRequestParameters = serde_json::from_value(json!({
            "response_type": "id_token",
            "scope": "openid",
            "nonce": "n-0S6_WzA2Mj",
            "client_metadata_uri": format!("{}/client_metadata", server.uri())
        }))
        .unwrap();

        assert_eq!(
            SIOPv2::get_relying_party_supported_algorithms(&local_client(), &parameters)
                .await
                .unwrap(),
            vec![JwsAlgorithm::ES256]
        );
        assert_eq!(
            SIOPv2::get_relying_party_supported_syntax_types(&local_client(), &parameters)
                .await
                .unwrap(),
            vec!["did:key".parse::<SubjectSyntaxType>().unwrap()]
        );
    }

    #[tokio::test]
    async fn an_id_token_signed_response_alg_the_library_does_not_know_names_no_algorithm() {
        let parameters = |client_metadata: serde_json::Value| -> AuthorizationRequestParameters {
            serde_json::from_value(json!({
                "response_type": "id_token",
                "scope": "openid",
                "nonce": "n-0S6_WzA2Mj",
                "client_metadata": client_metadata
            }))
            .unwrap()
        };
        let algorithms = async |client_metadata: serde_json::Value| {
            SIOPv2::get_relying_party_supported_algorithms(&local_client(), &parameters(client_metadata))
                .await
                .unwrap()
        };

        // The relying party asked for one algorithm: the provider signs with that one or not at all.
        for name in ["RS384", "ES512", "eddsa", "none"] {
            let asked_for =
                json!({ "subject_syntax_types_supported": ["did:test"], "id_token_signed_response_alg": name });
            assert_eq!(algorithms(asked_for).await, vec![], "{name}");
        }

        // The controls: a name the library knows, and no name at all.
        let asked_for =
            json!({ "subject_syntax_types_supported": ["did:test"], "id_token_signed_response_alg": "ML-DSA-65" });
        assert_eq!(algorithms(asked_for).await, vec![JwsAlgorithm::MlDsa65]);
        let not_asked = json!({ "subject_syntax_types_supported": ["did:test"] });
        assert_eq!(algorithms(not_asked).await, vec![JwsAlgorithm::EdDSA]);
    }

    use oid4vc_core::authorization_response::AuthorizationResponse;
    use oid4vc_core::test_utils::{KeyStoreSubject, WithVerifier};

    const RELYING_PARTY: &str = "did:test:relying-party";

    /// The response of a provider with a key for `algorithm`: an ID Token for [`RELYING_PARTY`] signed with that key.
    async fn response_signed_with(algorithm: JwsAlgorithm) -> (Arc<KeyStoreSubject>, AuthorizationResponse<SIOPv2>) {
        let provider = Arc::new(
            KeyStoreSubject::new("did:test:provider", "key-1", algorithm)
                .await
                .unwrap(),
        );
        let parameters: AuthorizationRequestParameters = serde_json::from_value(json!({
            "response_type": "id_token",
            "scope": "openid",
            "nonce": "n-0S6_WzA2Mj",
            "client_metadata": { "subject_syntax_types_supported": ["did:test"] }
        }))
        .unwrap();
        let id_token = SIOPv2::generate_token(
            provider.clone(),
            RELYING_PARTY,
            &parameters,
            &Default::default(),
            "did:test",
            algorithm,
        )
        .await
        .unwrap();
        let response = SIOPv2::build_authorization_response(
            id_token,
            Default::default(),
            "https://client.example.org/cb".to_string(),
            None,
        )
        .unwrap();
        (provider, response)
    }

    #[tokio::test]
    async fn an_id_token_is_written_with_the_typ_jwt() {
        let (_, response) = response_signed_with(JwsAlgorithm::EdDSA).await;

        assert_eq!(
            oid4vc_core::test_utils::header_text(&response.extension.id_token),
            r#"{"alg":"EdDSA","typ":"JWT","kid":"did:test:provider#key-1"}"#
        );
    }

    #[tokio::test]
    async fn an_id_token_signed_with_an_algorithm_the_relying_party_did_not_ask_for_is_refused() {
        // Each ID Token is signed correctly, and the relying party resolves the key that signed it.
        for (asked_for, signed_with) in [
            (JwsAlgorithm::MlDsa65, JwsAlgorithm::EdDSA),
            (JwsAlgorithm::MlDsa65, JwsAlgorithm::ES256),
            (JwsAlgorithm::MlDsa87, JwsAlgorithm::MlDsa44),
            (JwsAlgorithm::EdDSA, JwsAlgorithm::MlDsa44),
            (JwsAlgorithm::EdDSA, JwsAlgorithm::ES256),
        ] {
            let (provider, response) = response_signed_with(signed_with).await;
            let relying_party = || Validator::Subject(provider.clone());

            let error = SIOPv2::decode_authorization_response(relying_party(), &response, &[asked_for])
                .await
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("A JWT signed with {signed_with} is not accepted here.")
            );
            // No list, no algorithm: there is no default.
            assert!(
                SIOPv2::decode_authorization_response(relying_party(), &response, &[])
                    .await
                    .is_err()
            );

            // The control: asked for, the same ID Token is valid.
            let id_token = SIOPv2::decode_authorization_response(relying_party(), &response, &[asked_for, signed_with])
                .await
                .unwrap();
            assert_eq!(id_token.rfc7519_claims.aud.as_deref(), Some(RELYING_PARTY));
        }
    }

    #[tokio::test]
    async fn a_relying_party_refuses_an_id_token_signed_with_an_algorithm_outside_the_list_it_is_given() {
        // The ID Token is signed correctly, and the relying party resolves the key that signed it.
        let (provider, response) = response_signed_with(JwsAlgorithm::ES256).await;
        let relying_party = KeyStoreSubject::new(RELYING_PARTY, "key-1", JwsAlgorithm::EdDSA)
            .await
            .unwrap()
            .knowing(&provider);
        let relying_party = crate::RelyingParty::new(Arc::new(relying_party), "did:test").unwrap();

        for accepted_algorithms in [&[JwsAlgorithm::EdDSA, JwsAlgorithm::MlDsa65][..], &[]] {
            #[allow(deprecated)]
            let error = relying_party
                .validate_response(&response, accepted_algorithms)
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), "A JWT signed with ES256 is not accepted here.");
        }

        // The control: with its algorithm in the list, the same ID Token is valid.
        #[allow(deprecated)]
        let id_token = relying_party
            .validate_response(&response, &[JwsAlgorithm::EdDSA, JwsAlgorithm::ES256])
            .await
            .unwrap();
        assert_eq!(id_token.rfc7519_claims.aud.as_deref(), Some(RELYING_PARTY));
    }

    #[tokio::test]
    async fn an_id_token_is_verified_by_the_verifier_of_the_relying_party() {
        let (provider, response) = response_signed_with(JwsAlgorithm::EdDSA).await;
        let relying_party = KeyStoreSubject::new(RELYING_PARTY, "key-1", JwsAlgorithm::EdDSA)
            .await
            .unwrap()
            .knowing(&provider);
        let relying_party = Arc::new(WithVerifier::new(relying_party));

        #[allow(deprecated)]
        let id_token = crate::RelyingParty::new(relying_party.clone(), "did:test")
            .unwrap()
            .validate_response(&response, &[JwsAlgorithm::EdDSA])
            .await
            .unwrap();

        assert_eq!(id_token.nonce.as_deref(), Some("n-0S6_WzA2Mj"));
        assert_eq!(relying_party.verifier.count(), 1);
    }
}
