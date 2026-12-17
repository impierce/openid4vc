use crate::authorization_request::{AuthorizationRequestBuilder, AuthorizationRequestParameters};
use crate::token::vp_token::VpToken;
use crate::token::vp_token_validator::DecodedVpToken;
use anyhow::anyhow;
use oid4vc_core::Subject;
use oid4vc_core::SubjectSyntaxType;
use oid4vc_core::client_metadata::ClientMetadataResource;
use oid4vc_core::jwt::JwsAlgorithm;
use oid4vc_core::openid4vc_extension::{OpenID4VC, RequestHandle, ResponseHandle};
use oid4vc_core::{authorization_response::AuthorizationResponse, openid4vc_extension::Extension};
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use std::sync::Arc;

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct AuthorizationResponseParameters {
    pub vp_token: VpToken,
}

/// This is the [`RequestHandle`] for the [`OID4VP`] extension.
#[derive(Debug, PartialEq, Clone)]
pub struct RequestHandler {}
impl RequestHandle for RequestHandler {
    type Parameters = AuthorizationRequestParameters;
    type Builder = AuthorizationRequestBuilder;
}

/// This is the [`ResponseHandle`] for the [`OID4VP`] extension.
#[derive(Debug, PartialEq, Clone)]
pub struct ResponseHandler {}
impl ResponseHandle for ResponseHandler {
    type Input = VpToken;
    type Parameters = AuthorizationResponseParameters;
    type ResponseItem = DecodedVpToken;
}

/// This is the [`Extension`] implementation for the [`OID4VP`] extension.
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct OID4VP;
impl OpenID4VC for OID4VP {}
impl Extension for OID4VP {
    type RequestHandle = RequestHandler;
    type ResponseHandle = ResponseHandler;

    // TODO: https://github.com/impierce/openid4vc/pull/98/files/2f8e4f76d9b90c6750f3b1b1ca507e8e63fb43a7#r2263004787
    async fn generate_token(
        _subject: Arc<dyn Subject + 'static>,
        _client_id: &str,
        _extension_parameters: &<Self::RequestHandle as RequestHandle>::Parameters,
        _user_input: &<Self::ResponseHandle as ResponseHandle>::Input,
        _subject_syntax_type: impl TryInto<SubjectSyntaxType>,
        _signing_algorithm: impl TryInto<JwsAlgorithm>,
    ) -> anyhow::Result<Vec<String>> {
        Ok(vec![])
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

        // TODO: in this current solution we assume that if there is a`ClaimFormatDesignation::JwtVcJson` `alg` present
        // in the client_metadata that this same `alg` will apply for the signing of all the credentials and the VP as
        // well as the Proof of Possession.
        match client_metadata {
            // Fetch the client metadata from the given URI.
            // TODO: Add LDP VC
            ClientMetadataResource::ClientMetadata { extension, .. } => extension
                .vp_formats_supported
                .jwt_vc_json
                .and_then(|params| params.alg_values)
                .or_else(|| {
                    extension
                        .vp_formats_supported
                        .dc_sd_jwt
                        .and_then(|params| params.sd_jwt_alg_values)
                })
                .or_else(|| {
                    extension
                        .vp_formats_supported
                        .vc_sd_jwt
                        .and_then(|params| params.sd_jwt_alg_values)
                })
                .map(|alg_values| alg_values.algorithms())
                .ok_or_else(|| anyhow!("No supported algorithms found")),
            ClientMetadataResource::ClientMetadataUri(_) => {
                anyhow::bail!("The client metadata at `client_metadata_uri` is itself a `client_metadata_uri`")
            }
        }
    }

    async fn get_relying_party_supported_syntax_types(
        client: &reqwest_middleware::ClientWithMiddleware,
        authorization_request: &<Self::RequestHandle as RequestHandle>::Parameters,
    ) -> anyhow::Result<Vec<SubjectSyntaxType>> {
        let client_metadata = match &authorization_request.client_metadata {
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
            ClientMetadataResource::ClientMetadata { other, .. } => {
                let subject_syntax_types_supported: Vec<SubjectSyntaxType> = other
                    // TODO(ngdil): this is a custom implementation at the moment as `subject_syntax_types_supported` is
                    // strictly a `SIOPv2` Client Metadata parameter and is not mentioned in the `OID4VP` documentation. It
                    // is expected that that a similar parameter will be added to the `OID4VP` Client Metadata.
                    .get("subject_syntax_types_supported")
                    .and_then(|subject_syntax_types_supported| subject_syntax_types_supported.as_array())
                    .map(|subject_syntax_types_supported| {
                        subject_syntax_types_supported
                            .iter()
                            // A value this library cannot parse is one it cannot match either: skip it.
                            .filter_map(|subject_syntax_type| {
                                SubjectSyntaxType::from_str(subject_syntax_type.as_str()?).ok()
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                Ok(subject_syntax_types_supported)
            }
        }
    }

    fn build_authorization_response(
        // TODO: https://github.com/impierce/openid4vc/pull/98/files/2f8e4f76d9b90c6750f3b1b1ca507e8e63fb43a7#r2263004787
        _jwts: Vec<String>,
        user_input: <Self::ResponseHandle as ResponseHandle>::Input,
        redirect_uri: String,
        state: Option<String>,
    ) -> anyhow::Result<AuthorizationResponse<Self>> {
        Ok(AuthorizationResponse {
            redirect_uri,
            state,
            extension: AuthorizationResponseParameters { vp_token: user_input },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authorization_request::AuthorizationRequestParameters;
    use oid4vc_core::DidMethod;
    use serde_json::json;

    #[tokio::test]
    async fn test_relying_party_supported_syntax_types_skip_invalid_values() {
        let parameters: AuthorizationRequestParameters = serde_json::from_value(json!({
            "response_type": "vp_token",
            "dcql_query": {
                "credentials": [{"id": "pid", "format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1"]}}]
            },
            "response_mode": "direct_post",
            "nonce": "n-0S6_WzA2Mj",
            "client_metadata": {
                "vp_formats_supported": {"dc+sd-jwt": {"sd-jwt_alg_values": ["ES256"]}},
                "subject_syntax_types_supported": ["did:KEY", 42, "did:key"]
            }
        }))
        .unwrap();

        assert_eq!(
            OID4VP::get_relying_party_supported_syntax_types(&oid4vc_core::http_client().into(), &parameters)
                .await
                .unwrap(),
            vec![SubjectSyntaxType::Did(DidMethod::from_str("did:key").unwrap())]
        );
    }

    #[tokio::test]
    async fn a_verifier_that_lists_no_algorithm_the_library_knows_supports_none() {
        let algorithms = async |vp_formats_supported: serde_json::Value| {
            let parameters: AuthorizationRequestParameters = serde_json::from_value(json!({
                "response_type": "vp_token",
                "dcql_query": {
                    "credentials": [{"id": "pid", "format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1"]}}]
                },
                "response_mode": "direct_post",
                "nonce": "n-0S6_WzA2Mj",
                "client_metadata": {
                    "vp_formats_supported": vp_formats_supported,
                    "subject_syntax_types_supported": ["did:key"]
                }
            }))
            .unwrap();
            OID4VP::get_relying_party_supported_algorithms(&oid4vc_core::http_client().into(), &parameters)
                .await
                .unwrap()
        };

        // The Wallet has no algorithm to sign with: none is taken in place of the ones the Verifier listed.
        for vp_formats_supported in [
            json!({ "jwt_vc_json": { "alg_values": ["RS384", "ES512"] } }),
            json!({ "dc+sd-jwt": { "sd-jwt_alg_values": ["Ed25519", " ES256"] } }),
            json!({ "vc+sd-jwt": { "sd-jwt_alg_values": ["none"] } }),
        ] {
            assert_eq!(
                algorithms(vp_formats_supported.clone()).await,
                vec![],
                "{vp_formats_supported}"
            );
        }

        // The control: the algorithms the library knows, of those the Verifier listed.
        let listed = json!({ "dc+sd-jwt": { "sd-jwt_alg_values": ["Ed25519", "ES256", "ML-DSA-65"] } });
        assert_eq!(
            algorithms(listed).await,
            vec![JwsAlgorithm::ES256, JwsAlgorithm::MlDsa65]
        );
    }

    /// A client for the plain `http` mock server on loopback, which the default client refuses. Building the default
    /// client first installs the TLS provider a plain `reqwest::Client` needs.
    fn local_client() -> reqwest_middleware::ClientWithMiddleware {
        let _ = oid4vc_core::http_client();
        reqwest::Client::new().into()
    }

    /// A `client_metadata_uri` returns the metadata object itself, here the Verifier metadata example of OID4VP 1.0.
    #[tokio::test]
    async fn client_metadata_uri_returns_the_metadata_object() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let mut metadata: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/examples/client_metadata/examples/client_metadata/w3c_jwt_verifier_metadata.json"
        ))
        .unwrap();
        metadata["subject_syntax_types_supported"] = json!(["did:key"]);
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/client_metadata"))
            .respond_with(ResponseTemplate::new(200).set_body_json(metadata))
            .mount(&server)
            .await;
        let parameters: AuthorizationRequestParameters = serde_json::from_value(json!({
            "response_type": "vp_token",
            "dcql_query": serde_json::from_str::<serde_json::Value>(include_str!("../tests/examples/request/dcql_jwt_vc.json")).unwrap(),
            "response_mode": "direct_post",
            "nonce": "n-0S6_WzA2Mj",
            "client_metadata_uri": format!("{}/client_metadata", server.uri())
        }))
        .unwrap();

        assert_eq!(
            OID4VP::get_relying_party_supported_algorithms(&local_client(), &parameters)
                .await
                .unwrap(),
            vec![JwsAlgorithm::ES256, JwsAlgorithm::ES384]
        );
        assert_eq!(
            OID4VP::get_relying_party_supported_syntax_types(&local_client(), &parameters)
                .await
                .unwrap(),
            vec![SubjectSyntaxType::Did(DidMethod::from_str("did:key").unwrap())]
        );
    }
}
