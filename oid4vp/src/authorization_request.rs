use crate::dcql::dcql_query::DcqlQuery;
use crate::oid4vp::OID4VP;
use anyhow::{Result, anyhow};
use is_empty::IsEmpty;
use monostate::MustBe;
use nutype::nutype;
use oid4vc_core::authorization_request::{Object, RedirectOrResponseUri};
use oid4vc_core::builder_fn;
use oid4vc_core::jwt::JwsAlgorithm;
use oid4vc_core::utils::predicates::not_empty;
use oid4vc_core::{
    RFC7519Claims, authorization_request::AuthorizationRequest, client_metadata::ClientMetadataResource, scope::Scope,
};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use std::fmt;
use url::Url;

#[derive(Debug, Clone, PartialEq)]
pub struct ClientId {
    prefix: ClientIdPrefix,
    identifier: String,
}

/// The Client ID Scheme enables the use of different mechanisms to obtain and validate the Verifier's metadata. As
/// described here: <https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#name-client-identifier-prefix-an>
#[derive(Debug, PartialEq, Clone)]
pub enum ClientIdPrefix {
    PreRegistered,
    RedirectUri,
    OpenidFederation,
    DecentralizedIdentifier,
    VerifierAttestation,
    X509SanDns,
    X509Hash,
}

impl std::fmt::Display for ClientIdPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientIdPrefix::PreRegistered => write!(f, "pre-registered"),
            ClientIdPrefix::RedirectUri => write!(f, "redirect_uri"),
            ClientIdPrefix::OpenidFederation => write!(f, "openid_federation"),
            ClientIdPrefix::DecentralizedIdentifier => write!(f, "decentralized_identifier"),
            ClientIdPrefix::VerifierAttestation => write!(f, "verifier_attestation"),
            ClientIdPrefix::X509SanDns => write!(f, "x509_san_dns"),
            ClientIdPrefix::X509Hash => write!(f, "x509_hash"),
        }
    }
}

impl ClientId {
    pub fn new(prefix: ClientIdPrefix, identifier: String) -> Self {
        Self { prefix, identifier }
    }
    pub fn prefix(&self) -> &ClientIdPrefix {
        &self.prefix
    }
    pub fn identifier(&self) -> &str {
        &self.identifier
    }
}

impl std::str::FromStr for ClientId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // A pre-registered Client Identifier carries no prefix, so `pre-registered:` is an unknown prefix like any other:
        // accepting it would print the identifier without it, and an identifier containing `:` would then re-parse under
        // another prefix.
        if let Some((prefix_str, identifier)) = s.split_once(':') {
            let prefix = match prefix_str {
                "redirect_uri" => ClientIdPrefix::RedirectUri,
                "openid_federation" => ClientIdPrefix::OpenidFederation,
                "decentralized_identifier" => ClientIdPrefix::DecentralizedIdentifier,
                "verifier_attestation" => ClientIdPrefix::VerifierAttestation,
                "x509_san_dns" => ClientIdPrefix::X509SanDns,
                "x509_hash" => ClientIdPrefix::X509Hash,
                _ => return Err(format!("Unknown client ID prefix: {prefix_str}")),
            };
            Ok(Self {
                prefix,
                identifier: identifier.to_string(),
            })
        } else {
            Ok(Self {
                prefix: ClientIdPrefix::PreRegistered, // defaults to PreRegistered if no prefix is provided
                identifier: s.to_string(),
            })
        }
    }
}

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.prefix {
            ClientIdPrefix::PreRegistered => write!(f, "{}", self.identifier),
            _ => write!(f, "{}:{}", self.prefix, self.identifier),
        }
    }
}

#[allow(dead_code)]
#[derive(Deserialize, Debug, PartialEq, Eq, Hash, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialFormatIdentifier {
    JwtVcJson,
    JwtVpJson,
    LdpVc,
    LdpVp,
    MsoMdoc,
    #[serde(rename = "dc+sd-jwt")]
    DcSdJwt,
}

/// [`AuthorizationRequest`] claims specific to [`OID4VP`] and as defined in the spec: <https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#name-authorization-request>.
#[skip_serializing_none]
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct AuthorizationRequestParameters {
    pub response_type: MustBe!("vp_token"),
    // TODO: Implement support for other response types. Currently only vp_token is supported.
    pub dcql_query: DcqlQuery,
    pub response_mode: String,
    pub scope: Option<Scope>,
    pub nonce: String,
    #[serde(flatten)]
    pub client_metadata: ClientMetadataResource<ClientMetadataParameters>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction_data: Option<TransactionData>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verifier_info: Option<VerifierInfo>,
    // TODO: When support for `request_uri` is added, this field should be used to indicate the HTTP method to retrieve the request object from the `request_uri`.
    // We must then add validation to ensure that `request_uri_method` is only set when `request_uri` is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_uri_method: Option<RequestUriMethod>,
}

#[nutype(
    validate(predicate = not_empty),
    derive(Debug, PartialEq, Clone, Serialize, Deserialize)
)]
pub struct TransactionData(Vec<String>);

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone, Default)]
pub struct VerifierInfoAttestation {
    pub format: String,
    pub data: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_ids: Option<CredentialIds>,
}

#[nutype(
    validate(predicate = not_empty),
    derive(Debug, PartialEq, Clone, Serialize, Deserialize)
)]
pub struct VerifierInfo(Vec<VerifierInfoAttestation>);

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
#[serde(rename_all = "lowercase")]
pub enum RequestUriMethod {
    Get,
    Post,
}
#[nutype(
    validate(predicate = not_empty),
    derive(Debug, PartialEq, Clone, Serialize, Deserialize)
)]
pub struct CredentialIds(Vec<String>);

#[nutype(
    validate(predicate = not_empty),
    derive(Debug, PartialEq, Clone, Serialize, Deserialize)
)]
pub struct EncryptedResponseEncValues(Vec<String>);

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone, Default)]
pub struct ClientMetadataParameters {
    /// Object defining the formats and proof types of Verifiable Presentations and Verifiable Credentials that a
    /// Verifier supports.
    /// As described here: <https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#name-additional-wallet-metadata->
    pub vp_formats_supported: VpFormatsSupported,
    /// TODO: Implement encryption response support.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_response_enc_values_supported: Option<EncryptedResponseEncValues>,
    /// TODO: Not yet implemented. Requires further implementation of a JWK library.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks: Option<JsonWebKeySet>,
}

// TODO: Temporary placeholder structure until we add a proper JWK library
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct JsonWebKeySet {
    pub keys: Vec<JsonWebKey>,
}

// TODO: Temporary placeholder structure until we add a proper JWK library.
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct JsonWebKey {
    pub kid: String,
}

#[skip_serializing_none]
#[derive(Deserialize, Debug, Default, PartialEq, Clone, Serialize)]
pub struct VpFormatsSupported {
    pub jwt_vc_json: Option<JwtVcJsonParameters>,
    pub jwt_vp_json: Option<JwtVpJsonParameters>,
    #[serde(rename = "dc+sd-jwt")]
    pub dc_sd_jwt: Option<DcSdJwtParameters>,
    #[serde(rename = "vc+sd-jwt")]
    pub vc_sd_jwt: Option<VcSdJwtParameters>,
    pub ldp_vc: Option<LdpVcParameters>,
    pub di_vp: Option<DiVpParameters>,
    pub mso_mdoc: Option<MsoMdocParameters>,
}

/// A non-empty list of the algorithms a Verifier supports for a format (`alg_values`, `sd-jwt_alg_values`,
/// `kb-jwt_alg_values`; OpenID4VP 1.0, Appendix B.1.3.1.3 and B.3.4).
///
/// The list is kept as the Verifier wrote it, and is written back unchanged: it may name algorithms this library does
/// not know (`RS384`, `ES512`, fully-specified identifiers such as `Ed25519`) and hold values that are no name at all.
/// [`Self::names`] are the entries that are a name, [`Self::algorithms`] those that name a [`JwsAlgorithm`]: what the
/// Wallet chooses from.
#[nutype(
    validate(predicate = not_empty),
    derive(Debug, PartialEq, Clone, Serialize, Deserialize, AsRef)
)]
pub struct AlgValues(Vec<serde_json::Value>);

impl AlgValues {
    /// The list of these algorithms, by their names. An empty list is an error.
    pub fn of(algorithms: impl IntoIterator<Item = JwsAlgorithm>) -> Result<Self, AlgValuesError> {
        Self::try_new(
            algorithms
                .into_iter()
                .map(|algorithm| serde_json::Value::from(algorithm.as_str()))
                .collect::<Vec<_>>(),
        )
    }

    /// The entries that are a name, as they were written.
    pub fn names(&self) -> Vec<&str> {
        self.as_ref().iter().filter_map(serde_json::Value::as_str).collect()
    }

    /// The algorithms of the list this library knows, in the order of the list.
    pub fn algorithms(&self) -> Vec<JwsAlgorithm> {
        self.names().into_iter().filter_map(|name| name.parse().ok()).collect()
    }
}

#[derive(Deserialize, Debug, PartialEq, Clone, Serialize)]
pub struct JwtVcJsonParameters {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alg_values: Option<AlgValues>,
}

#[derive(Deserialize, Debug, Default, PartialEq, Clone, Serialize)]
pub struct JwtVpJsonParameters {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alg_values: Option<AlgValues>,
}

#[derive(Deserialize, Debug, Default, PartialEq, Clone, Serialize)]
pub struct DcSdJwtParameters {
    #[serde(rename = "sd-jwt_alg_values", skip_serializing_if = "Option::is_none")]
    pub sd_jwt_alg_values: Option<AlgValues>,
    #[serde(rename = "kb-jwt_alg_values", skip_serializing_if = "Option::is_none")]
    pub kb_jwt_alg_values: Option<AlgValues>,
}

#[derive(Deserialize, Debug, Default, PartialEq, Clone, Serialize)]
pub struct VcSdJwtParameters {
    #[serde(rename = "sd-jwt_alg_values", skip_serializing_if = "Option::is_none")]
    pub sd_jwt_alg_values: Option<AlgValues>,
    #[serde(rename = "kb-jwt_alg_values", skip_serializing_if = "Option::is_none")]
    pub kb_jwt_alg_values: Option<AlgValues>,
}

#[nutype(
    validate(predicate = not_empty),
    derive(Debug, PartialEq, Clone, Serialize, Deserialize)
)]
pub struct ProofTypeValues(Vec<String>);

#[derive(Deserialize, Debug, Default, PartialEq, Clone, Serialize)]
pub struct LdpVcParameters {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof_type_values: Option<ProofTypeValues>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptosuite_values: Option<Vec<String>>,
}

#[derive(Deserialize, Debug, Default, PartialEq, Clone, Serialize)]
pub struct DiVpParameters {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof_type_values: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptosuite_values: Option<Vec<String>>,
}

#[derive(Deserialize, Debug, Default, PartialEq, Clone, Serialize)]
pub struct MsoMdocParameters {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuerauth_alg_values: Option<Vec<i32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deviceauth_alg_values: Option<Vec<i32>>,
}

/// Builder for the Authorization Request as defined in the spec: <https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#name-authorization-request>
/// NOTE: this Authorization Request is not to be confused with the same-named request in OpenID for Verifiable Credential Issuance.
#[derive(Debug, Default, IsEmpty)]
pub struct AuthorizationRequestBuilder {
    rfc7519_claims: RFC7519Claims,
    dcql_query: Option<DcqlQuery>,
    client_id: Option<ClientId>,
    response_uri: Option<Url>,
    // FIX! TODO: Make sure state is required when presentations are requested WITHOUT holder binding proofs.
    state: Option<String>,
    scope: Option<Scope>,
    response_mode: Option<String>,
    nonce: Option<String>,
    client_metadata: Option<ClientMetadataResource<ClientMetadataParameters>>,
    custom_url_scheme: Option<String>,
    transaction_data: Option<TransactionData>,
    verifier_info: Option<VerifierInfo>,
    request_uri_method: Option<RequestUriMethod>,
}

impl AuthorizationRequestBuilder {
    builder_fn!(rfc7519_claims, iss, String);
    builder_fn!(rfc7519_claims, sub, String);
    builder_fn!(rfc7519_claims, aud, String);
    builder_fn!(rfc7519_claims, exp, i64);
    builder_fn!(rfc7519_claims, nbf, i64);
    builder_fn!(rfc7519_claims, iat, i64);
    builder_fn!(rfc7519_claims, jti, String);
    builder_fn!(response_mode, String);
    builder_fn!(client_id, ClientId);
    builder_fn!(scope, Scope);
    builder_fn!(response_uri, Url);
    builder_fn!(nonce, String);
    builder_fn!(client_metadata, ClientMetadataResource<ClientMetadataParameters>);
    builder_fn!(state, String);
    builder_fn!(dcql_query, DcqlQuery);
    builder_fn!(custom_url_scheme, String);
    builder_fn!(transaction_data, TransactionData);
    builder_fn!(verifier_info, VerifierInfo);
    builder_fn!(request_uri_method, RequestUriMethod);

    pub fn build(mut self) -> Result<AuthorizationRequest<Object<OID4VP>>> {
        match (self.client_id.take(), self.is_empty()) {
            (None, _) => Err(anyhow!("`client_id` parameter is required.")),
            (Some(client_id), false) => {
                let extension = AuthorizationRequestParameters {
                    response_type: MustBe!("vp_token"),
                    dcql_query: self
                        .dcql_query
                        .take()
                        .ok_or_else(|| anyhow!("`dcql_query` parameter is required."))?,
                    scope: self.scope.take(),
                    response_mode: self
                        .response_mode
                        .take()
                        .ok_or_else(|| anyhow!("`response_mode` parameter is required."))?,
                    nonce: self
                        .nonce
                        .take()
                        .ok_or_else(|| anyhow!("`nonce` parameter is required."))?,
                    client_metadata: self
                        .client_metadata
                        .take()
                        .ok_or_else(|| anyhow!("`client_metadata` or `client_metadata_uri` is required."))?,
                    transaction_data: self.transaction_data.take(),
                    verifier_info: self.verifier_info.take(),
                    request_uri_method: self.request_uri_method.take(),
                };

                Ok(AuthorizationRequest::<Object<OID4VP>> {
                    custom_url_scheme: self.custom_url_scheme.take().unwrap_or("openid".to_string()),
                    body: Object::<OID4VP> {
                        rfc7519_claims: self.rfc7519_claims,
                        client_id: client_id.to_string(),
                        uri: RedirectOrResponseUri::ResponseUri(
                            self.response_uri
                                .take()
                                .ok_or_else(|| anyhow!("`response_uri` parameter is required."))?,
                        ),
                        state: self.state.take(),
                        extension,
                    },
                })
            }
            _ => Err(anyhow!(
                "one of either `request_uri`, `request` or other parameters should be set"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::from_str;
    use std::collections::HashMap;
    use std::str::FromStr;

    #[test]
    fn alg_values_keep_every_entry_and_give_the_algorithms_the_library_knows() {
        // OpenID4VP 1.0, Appendix B.3.4: fully-specified identifiers such as `Ed25519`; `ES512` and `Ed448` are not
        // algorithms of `JwsAlgorithm` either.
        let json = r#"["Ed25519","ES256","ES256K","EdDSA","ES512","Ed448",-7]"#;
        let alg_values: AlgValues = from_str(json).unwrap();
        assert_eq!(
            alg_values.names(),
            ["Ed25519", "ES256", "ES256K", "EdDSA", "ES512", "Ed448"]
        );
        assert_eq!(
            alg_values.algorithms(),
            [JwsAlgorithm::ES256, JwsAlgorithm::ES256K, JwsAlgorithm::EdDSA]
        );
        assert_eq!(serde_json::to_string(&alg_values).unwrap(), json);
    }

    #[test]
    fn alg_values_read_and_write_ml_dsa() {
        // The `alg` values of RFC 9964, Section 3.
        let json = r#"["ML-DSA-44","ML-DSA-65","ML-DSA-87","ES256"]"#;
        let alg_values: AlgValues = from_str(json).unwrap();
        let algorithms = [
            JwsAlgorithm::MlDsa44,
            JwsAlgorithm::MlDsa65,
            JwsAlgorithm::MlDsa87,
            JwsAlgorithm::ES256,
        ];
        assert_eq!(alg_values.algorithms(), algorithms);
        assert_eq!(serde_json::to_string(&alg_values).unwrap(), json);
        assert_eq!(AlgValues::of(algorithms).unwrap(), alg_values);
    }

    #[test]
    fn alg_values_with_no_known_algorithm_read_and_write_back_and_name_no_algorithm() {
        for json in [
            r#"["Ed25519","Ed448"]"#,
            r#"["RS384"]"#,
            r#"["HS256","none"]"#,
            r#"[-7,-9]"#,
        ] {
            let alg_values: AlgValues = from_str(json).unwrap();
            assert!(alg_values.algorithms().is_empty(), "{json}");
            assert_eq!(serde_json::to_string(&alg_values).unwrap(), json);
        }
    }

    #[test]
    fn alg_values_name_an_algorithm_by_its_exact_name() {
        // RFC 7515, Section 4.1.1: an `alg` value is "a case-sensitive ASCII string".
        let json = r#"[" ES256","ES256 ","es256","EDDSA","ES256\u0000","ML-DSA-65\n"]"#;
        let alg_values: AlgValues = from_str(json).unwrap();

        assert_eq!(alg_values.names().len(), 6);
        assert!(alg_values.algorithms().is_empty(), "{:?}", alg_values.algorithms());
        assert_eq!(serde_json::to_string(&alg_values).unwrap(), json);
    }

    #[test]
    fn alg_values_that_are_empty_or_no_list_are_an_error() {
        assert!(from_str::<AlgValues>("[]").is_err());
        assert!(from_str::<AlgValues>(r#""ES256""#).is_err());
        assert!(AlgValues::of([]).is_err());
    }

    #[test]
    fn client_metadata_with_a_verifier_listing_more_algorithms_than_the_library_knows_reads_and_writes_back() {
        // The algorithms the OpenID Foundation conformance suite's verifier (release v5.3.4) lists.
        let listed = r#"["RS256","RS384","RS512","PS256","PS384","PS512","ES256","ES256K","ES384","ES512","EdDSA","Ed25519","Ed448"]"#;
        let json = format!(
            r#"{{"vp_formats_supported":{{"dc+sd-jwt":{{"sd-jwt_alg_values":{listed},"kb-jwt_alg_values":{listed}}}}}}}"#
        );
        let client_metadata: ClientMetadataParameters = from_str(&json).unwrap();
        assert_eq!(serde_json::to_string(&client_metadata).unwrap(), json);

        let dc_sd_jwt = client_metadata.vp_formats_supported.dc_sd_jwt.unwrap();
        let known = vec![
            JwsAlgorithm::RS256,
            JwsAlgorithm::PS256,
            JwsAlgorithm::ES256,
            JwsAlgorithm::ES256K,
            JwsAlgorithm::ES384,
            JwsAlgorithm::EdDSA,
        ];
        assert_eq!(dc_sd_jwt.sd_jwt_alg_values.unwrap().algorithms(), known);
        assert_eq!(dc_sd_jwt.kb_jwt_alg_values.unwrap().algorithms(), known);
    }

    #[test]
    fn test_new_client_id() {
        let test_client_id = "openid_federation:example_client".parse::<ClientId>().unwrap();
        assert_eq!(test_client_id.prefix(), &ClientIdPrefix::OpenidFederation);
        assert_eq!(test_client_id.identifier(), "example_client");
    }

    #[test]
    fn test_pre_registered_client_id_has_no_prefix() {
        assert!("pre-registered:x509_san_dns:example.com".parse::<ClientId>().is_err());

        let client_id = "x509_san_dns:example.com:8443".parse::<ClientId>().unwrap();
        assert_eq!(client_id.to_string().parse::<ClientId>().unwrap(), client_id);
    }

    #[test]
    fn test_redirect_uri_client_id_prefix() {
        let client_id = "redirect_uri:https://client.example.org/cb"
            .parse::<ClientId>()
            .unwrap();
        assert_eq!(client_id.prefix(), &ClientIdPrefix::RedirectUri);
        assert_eq!(client_id.identifier(), "https://client.example.org/cb");
        assert_eq!(client_id.to_string(), "redirect_uri:https://client.example.org/cb");
        assert!(
            "response_uri:https://client.example.org/cb"
                .parse::<ClientId>()
                .is_err()
        );
    }

    #[test]
    fn test_redirect_client_id() {
        let test_redirect_id = "example_client".parse::<ClientId>().unwrap();
        assert_eq!(test_redirect_id.prefix(), &ClientIdPrefix::PreRegistered);
        assert_eq!(test_redirect_id.identifier(), "example_client");
    }

    #[test]
    fn test_client_metadata_parameters_jwt_vc_json() {
        let build: AuthorizationRequestBuilder = AuthorizationRequestBuilder::default()
            .client_id(ClientId::from_str("decentralized_identifier:example:123").unwrap())
            .response_uri(url::Url::parse("https://client.example.org/callback").unwrap())
            .nonce("n-0S6_WzA2Mj".to_string())
            .client_metadata(ClientMetadataResource::ClientMetadata {
                client_name: Some("My SimpleSample".to_string()),
                logo_uri: None,
                extension: ClientMetadataParameters {
                    vp_formats_supported: VpFormatsSupported {
                        jwt_vc_json: Some(JwtVcJsonParameters {
                            alg_values: Some(AlgValues::of([JwsAlgorithm::ES256, JwsAlgorithm::ES384]).unwrap()),
                        }),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                other: HashMap::new(),
            });
        let expected = from_str::<ClientMetadataParameters>(include_str!(
            "../tests/examples/client_metadata/examples/client_metadata/w3c_jwt_verifier_metadata.json"
        ))
        .unwrap();

        let auth_metadata = match build.client_metadata.as_ref().unwrap() {
            ClientMetadataResource::ClientMetadata { extension, .. } => extension,
            ClientMetadataResource::ClientMetadataUri { .. } => panic!(),
        };

        assert_eq!(auth_metadata, &expected);
    }

    #[test]
    fn test_client_metadata_parameters_sd_jwt_vc() {
        let build: AuthorizationRequestBuilder = AuthorizationRequestBuilder::default()
            .client_id(ClientId::from_str("decentralized_identifier:example:123").unwrap())
            .response_uri(url::Url::parse("https://client.example.org/callback").unwrap())
            .nonce("n-0S6_WzA2Mj".to_string())
            .client_metadata(ClientMetadataResource::ClientMetadata {
                client_name: Some("My SimpleSample".to_string()),
                logo_uri: None,
                extension: ClientMetadataParameters {
                    vp_formats_supported: VpFormatsSupported {
                        dc_sd_jwt: Some(DcSdJwtParameters {
                            sd_jwt_alg_values: Some(AlgValues::of([JwsAlgorithm::ES256, JwsAlgorithm::ES384]).unwrap()),
                            kb_jwt_alg_values: Some(AlgValues::of([JwsAlgorithm::ES256, JwsAlgorithm::ES384]).unwrap()),
                        }),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                other: HashMap::new(),
            });
        let expected = from_str::<ClientMetadataParameters>(include_str!(
            "../tests/examples/client_metadata/examples/client_metadata/sd_jwt_vc_verifier_metadata.json"
        ))
        .unwrap();

        let auth_metadata = match build.client_metadata.as_ref().unwrap() {
            ClientMetadataResource::ClientMetadata { extension, .. } => extension,
            ClientMetadataResource::ClientMetadataUri { .. } => panic!(),
        };

        assert_eq!(auth_metadata, &expected);
    }

    #[test]
    fn test_client_metadata_parameters_w3c_ldp_vc() {
        let build: AuthorizationRequestBuilder = AuthorizationRequestBuilder::default()
            .client_id(ClientId::from_str("decentralized_identifier:example:123").unwrap())
            .response_uri(url::Url::parse("https://client.example.org/callback").unwrap())
            .nonce("n-0S6_WzA2Mj".to_string())
            .client_metadata(ClientMetadataResource::ClientMetadata {
                client_name: Some("My SimpleSample".to_string()),
                logo_uri: None,
                extension: ClientMetadataParameters {
                    vp_formats_supported: VpFormatsSupported {
                        ldp_vc: Some(LdpVcParameters {
                            proof_type_values: Some(
                                ProofTypeValues::try_new(vec![
                                    "DataIntegrityProof".to_string(),
                                    "Ed25519Signature2020".to_string(),
                                ])
                                .unwrap(),
                            ),
                            cryptosuite_values: Some(vec![
                                "ecdsa-rdfc-2019".to_string(),
                                "ecdsa-sd-2023".to_string(),
                                "ecdsa-jcs-2019".to_string(),
                                "bbs-2023".to_string(),
                            ]),
                        }),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                other: HashMap::new(),
            });
        let expected = from_str::<ClientMetadataParameters>(include_str!(
            "../tests/examples/client_metadata/examples/client_metadata/w3c_ldp_verifier_metadata.json"
        ))
        .unwrap();

        let auth_metadata = match build.client_metadata.as_ref().unwrap() {
            ClientMetadataResource::ClientMetadata { extension, .. } => extension,
            ClientMetadataResource::ClientMetadataUri { .. } => panic!(),
        };

        assert_eq!(auth_metadata, &expected);
    }

    #[test]
    fn test_client_metadata_parameters_mso_mdoc_verifier() {
        let build: AuthorizationRequestBuilder = AuthorizationRequestBuilder::default()
            .client_id(ClientId::from_str("decentralized_identifier:example:123").unwrap())
            .response_uri(url::Url::parse("https://client.example.org/callback").unwrap())
            .nonce("n-0S6_WzA2Mj".to_string())
            .client_metadata(ClientMetadataResource::ClientMetadata {
                client_name: Some("My SimpleSample".to_string()),
                logo_uri: None,
                extension: ClientMetadataParameters {
                    vp_formats_supported: VpFormatsSupported {
                        mso_mdoc: Some(MsoMdocParameters {
                            issuerauth_alg_values: Some(vec![-9, -50]),
                            deviceauth_alg_values: Some(vec![-9, -50]),
                        }),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                other: HashMap::new(),
            });
        let expected = from_str::<ClientMetadataParameters>(include_str!(
            "../tests/examples/client_metadata/examples/client_metadata/mso_mdoc_verifier_metadata.json"
        ))
        .unwrap();

        let auth_metadata = match build.client_metadata.as_ref().unwrap() {
            ClientMetadataResource::ClientMetadata { extension, .. } => extension,
            ClientMetadataResource::ClientMetadataUri { .. } => panic!(),
        };

        assert_eq!(auth_metadata, &expected);
    }

    #[test]
    fn test_encrypted_response_enc_values_non_empty() {
        let valid = EncryptedResponseEncValues::try_new(vec!["A128GCM".to_string(), "A256GCM".to_string()]);
        assert!(valid.is_ok());

        let invalid = EncryptedResponseEncValues::try_new(vec![]);
        assert!(invalid.is_err());
    }

    /// An integer beyond `u64` passes through a `serde_json::Value` as it does through JSON text, here in a client
    /// metadata parameter the request keeps as is, behind two `flatten`s. It did not while serde_json's
    /// `arbitrary_precision` was on.
    #[test]
    fn integer_beyond_u64_passes_through_value() {
        let request = AuthorizationRequest::<Object<OID4VP>>::builder()
            .client_id(
                "redirect_uri:https://client.example.org/cb"
                    .parse::<ClientId>()
                    .unwrap(),
            )
            .response_uri("https://client.example.org/post".parse::<Url>().unwrap())
            .response_mode("direct_post".to_string())
            .nonce("n-0S6_WzA2Mj".to_string())
            .dcql_query(from_str::<DcqlQuery>(include_str!("../tests/examples/request/dcql_jwt_vc.json")).unwrap())
            .client_metadata(ClientMetadataResource::ClientMetadata {
                client_name: None,
                logo_uri: None,
                extension: ClientMetadataParameters::default(),
                other: HashMap::new(),
            })
            .build()
            .unwrap();
        let mut value = serde_json::to_value(&request).unwrap();
        value["client_metadata"]["max_age"] = from_str("18446744073709551616").unwrap();
        let max_age = value["client_metadata"]["max_age"].clone();

        let from_value: AuthorizationRequest<Object<OID4VP>> = serde_json::from_value(value.clone()).unwrap();
        let ClientMetadataResource::ClientMetadata { other, .. } = &from_value.body.extension.client_metadata else {
            panic!("client_metadata is passed by value");
        };
        assert_eq!(other.get("max_age"), Some(&max_age));
        let from_text: AuthorizationRequest<Object<OID4VP>> = from_str(&value.to_string()).unwrap();
        assert_eq!(from_value, from_text);
        let generic: AuthorizationRequest<Object<oid4vc_core::openid4vc_extension::Generic>> =
            serde_json::from_value(value).unwrap();
        assert_eq!(
            AuthorizationRequest::<Object<OID4VP>>::from_generic(&generic).unwrap(),
            from_value
        );
    }
}
