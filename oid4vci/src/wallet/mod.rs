use crate::Proof;
use crate::authorization_details::AuthorizationDetailsObject;
use crate::authorization_request::{AuthorizationRequest, CodeChallengeMethod};
use crate::authorization_response::AuthorizationResponse;
use crate::credential_issuer::credential_configurations_supported::{
    AlgIdentifier, CredentialConfigurationsSupportedObject,
};
use crate::credential_issuer::{
    authorization_server_metadata::AuthorizationServerMetadata,
    credential_issuer_identifier::CredentialIssuerIdentifier, credential_issuer_metadata::CredentialIssuerMetadata,
};
use crate::credential_offer::CredentialOfferParameters;
use crate::credential_request::{CredentialIdentifierOrCredentialConfigurationId, CredentialRequest};
use crate::interactive_authorization_request::{
    InteractionType, InteractiveAuthorizationFollowUpRequest, InteractiveAuthorizationRequest,
};
use crate::interactive_authorization_response::InteractiveAuthorizationResponse;
use crate::nonce_response::NonceResponse;
use crate::notification_request::{NotificationEvent, NotificationRequest};
use crate::proof::{ProofKeyReference, ProofType};
use crate::proofs::Proofs;
use crate::{credential_response::CredentialResponse, token_request::TokenRequest, token_response::TokenResponse};
use anyhow::{Context as _, Result, anyhow};
use oid4vc_core::SubjectSyntaxType;
use oid4vc_core::authentication::subject::SigningSubject;
use oid4vc_core::jwt::JwsAlgorithm;
use oid4vc_core::utils::form_urlencoded::to_form_urlencoded_string;
use reqwest::Url;
use reqwest::header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderValue};
use reqwest_middleware::{ClientBuilder, ClientWithMiddleware};
use reqwest_retry::RetryTransientMiddleware;
use reqwest_retry::policies::ExponentialBackoff;
use std::str::FromStr;

#[derive(Debug)]
pub struct Wallet {
    pub subject: SigningSubject,
    pub supported_subject_syntax_types: Vec<SubjectSyntaxType>,
    pub client: ClientWithMiddleware,
    pub proof_signing_alg_values_supported: Vec<JwsAlgorithm>,
}

// TODO: Move everything related to pushed authorization response to a separate module?
/// Successful Pushed Authorization Request response as defined by RFC 9126.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PushedAuthorizationResponse {
    pub request_uri: String,
    pub expires_in: i64,
}

// TODO: Move everything related to pushed authorization response to a separate module?
/// Query parameters used to submit an Authorization Request by reference.
#[derive(Debug, serde::Deserialize, serde::Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema, utoipa::IntoParams))]
#[cfg_attr(feature = "utoipa", into_params(parameter_in = Query))]
pub struct AuthorizationRequestByReference {
    pub client_id: String,
    pub request_uri: String,
}

impl Wallet {
    pub fn new(
        subject: SigningSubject,
        supported_subject_syntax_types: Vec<impl TryInto<SubjectSyntaxType>>,
        proof_signing_alg_values_supported: Vec<JwsAlgorithm>,
    ) -> anyhow::Result<Self> {
        let client = with_retries(ClientBuilder::new(oid4vc_core::http_client()).with(oid4vc_core::PublicHosts));
        Ok(Self {
            subject,
            supported_subject_syntax_types: supported_subject_syntax_types
                .into_iter()
                .map(|subject_syntax_type| {
                    subject_syntax_type
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("Invalid did method."))
                })
                .collect::<Result<_>>()?,
            client,
            proof_signing_alg_values_supported,
        })
    }

    /// Sends this wallet's requests with `client` instead of [`oid4vc_core::http_client`], wrapped in the same retry
    /// middleware. For an application with a TLS policy of its own, such as pinned roots or a test CA in a debug build.
    /// The checks of the default client ([`oid4vc_core::http`]) are then the application's.
    pub fn with_http_client(mut self, client: reqwest::Client) -> Self {
        self.client = with_retries(ClientBuilder::new(client));
        self
    }

    // Only the host of `credential_offer_uri` is logged: a plain GET on the full URI returns the Credential Offer,
    // including any `pre-authorized_code` (OID4VCI 1.0, Section 4.1.3), so the URI is as sensitive as that code.
    #[tracing::instrument(level = "debug", err(Debug), skip(self, credential_offer_uri))]
    pub async fn get_credential_offer(&self, credential_offer_uri: Url) -> Result<CredentialOfferParameters> {
        tracing::info!(
            credential_offer_host = credential_offer_uri.host_str().unwrap_or_default(),
            "Fetching credential offer"
        );
        // The URI is left out of the error, as out of the logs.
        let response = oid4vc_core::send_without_url(self.client.get(credential_offer_uri))
            .await
            .context("Could not fetch the Credential Offer")?;
        let status = response.status();
        let text = oid4vc_core::read_text(response)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to read response body from credential offer endpoint: {e}"))?;
        tracing::trace!(%status, body = %text, "Credential offer response body");

        if !status.is_success() {
            return Err(anyhow::anyhow!(
                "Failed to get credential offer (HTTP {status}): {text}"
            ));
        }

        let offer: CredentialOfferParameters = serde_json::from_str(&text).map_err(|e| {
            anyhow::anyhow!(
                "Failed to parse credential offer (HTTP {status}, {} bytes): {e}",
                text.len()
            )
        })?;
        tracing::debug!(
            credential_issuer = %offer.credential_issuer,
            credential_configuration_ids = ?offer.credential_configuration_ids,
            "Received credential offer parameters"
        );
        Ok(offer)
    }

    #[tracing::instrument(level = "debug", err, skip(self))]
    pub async fn get_authorization_server_metadata(
        &self,
        credential_issuer_url: Url,
    ) -> Result<AuthorizationServerMetadata> {
        tracing::info!(%credential_issuer_url, "Fetching authorization server metadata");
        let mut oauth_authorization_server_endpoint = credential_issuer_url.clone();

        // According to RFC 8414, the path to the OAuth Authorization Server Metadata is formed by
        // appending `/.well-known/oauth-authorization-server` to the issuer's origin. If the issuer
        // URL contains a path, then that path must be appended to the well-known path.
        // See RFC 8414 Section 3: https://www.rfc-editor.org/rfc/rfc8414.html#section-3
        oauth_authorization_server_endpoint.set_path(&format!(
            "/.well-known/oauth-authorization-server{}",
            credential_issuer_url.path()
        ));

        oauth_authorization_server_endpoint
            .path_segments_mut()
            .map_err(|_| anyhow::anyhow!("unable to parse credential issuer url"))?
            .pop_if_empty();

        tracing::debug!(%oauth_authorization_server_endpoint, "Trying RFC 8414 OAuth authorization server metadata endpoint");
        let response = self.client.get(oauth_authorization_server_endpoint).send().await;

        if let Ok(response) = response {
            let status = response.status();
            // If the request to the `oauth-authorization-server` endpoint is successful, return the metadata.
            if status.is_success() {
                let text = oid4vc_core::read_text(response).await.map_err(|e| {
                    anyhow::anyhow!("Failed to read response body from OAuth authorization server endpoint: {e}")
                })?;
                let metadata = serde_json::from_str::<AuthorizationServerMetadata>(&text).map_err(|e| {
                    anyhow::anyhow!(
                        "Failed to parse authorization server metadata (HTTP {status}): {e}. Raw response: {text}"
                    )
                })?;
                tracing::debug!(?metadata, "Successfully retrieved OAuth authorization server metadata");
                return Ok(metadata);
            }
        }

        // If the request to the `oauth-authorization-server` endpoint fails, fallback to the OpenID Provider Configuration endpoint.
        // See RFC 8414 Section 5: https://www.rfc-editor.org/rfc/rfc8414.html#section-5
        let mut openid_configuration_endpoint = credential_issuer_url.clone();

        openid_configuration_endpoint
            .path_segments_mut()
            .map_err(|_| anyhow::anyhow!("unable to parse credential issuer url"))?
            .pop_if_empty()
            .push(".well-known")
            .push("openid-configuration");

        tracing::debug!(%openid_configuration_endpoint, "Trying fallback OpenID configuration endpoint");
        let response = self.client.get(openid_configuration_endpoint).send().await?;
        let status = response.status();
        let text = oid4vc_core::read_text(response)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to read response body from OpenID configuration endpoint: {e}"))?;

        if !status.is_success() {
            return Err(anyhow::anyhow!(
                "Failed to get metadata from both primary and fallback endpoints (HTTP {status}): {text}"
            ));
        }

        let metadata = serde_json::from_str::<AuthorizationServerMetadata>(&text).map_err(|e| {
            anyhow::anyhow!("Failed to parse OpenID configuration metadata (HTTP {status}): {e}. Raw response: {text}")
        })?;
        tracing::debug!(?metadata, "Successfully retrieved OpenID configuration metadata");
        Ok(metadata)
    }

    #[tracing::instrument(level = "debug", err, skip(self))]
    pub async fn get_credential_issuer_metadata(&self, credential_issuer_url: Url) -> Result<CredentialIssuerMetadata> {
        tracing::info!(%credential_issuer_url, "Fetching credential issuer metadata");
        let mut openid_credential_issuer_endpoint = credential_issuer_url.clone();
        let path = credential_issuer_url.path().trim_end_matches('/');
        openid_credential_issuer_endpoint.set_path(&format!("/.well-known/openid-credential-issuer{path}"));

        tracing::debug!(%openid_credential_issuer_endpoint, "Requesting OpenID credential issuer metadata");
        let response = self.client.get(openid_credential_issuer_endpoint).send().await?;
        let status = response.status();
        let text = oid4vc_core::read_text(response)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to read response body from credential issuer endpoint: {e}"))?;

        if !status.is_success() {
            return Err(anyhow::anyhow!(
                "Failed to get credential issuer metadata (HTTP {status}): {text}"
            ));
        }

        let metadata: CredentialIssuerMetadata = serde_json::from_str(&text).map_err(|e| {
            anyhow::anyhow!("Failed to parse credential issuer metadata (HTTP {status}): {e}. Raw response: {text}")
        })?;
        tracing::debug!(?metadata, "Successfully retrieved credential issuer metadata");
        Ok(metadata)
    }

    // TODO: Move everything related to pushed authorization response to a separate module?
    // TODO: refactor to reduce the number of arguments
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(level = "debug", err, skip(self, state, authorization_details, issuer_state))]
    pub async fn get_pushed_authorization_response(
        &self,
        pushed_authorization_request_endpoint: Url,
        client_id: &str,
        redirect_uri: Url,
        state: String,
        authorization_details: Option<Vec<AuthorizationDetailsObject>>,
        issuer_state: String,
        code_challenge: Option<String>,
        code_challenge_method: Option<CodeChallengeMethod>,
    ) -> Result<PushedAuthorizationResponse> {
        tracing::info!(%pushed_authorization_request_endpoint, %client_id, "Sending pushed authorization request (PAR)");
        let authorization_request = AuthorizationRequest {
            response_type: "code".to_string(),
            client_id: client_id.to_string(),
            redirect_uri: Some(redirect_uri),
            // TODO: add support for `scope`, see: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-3.3.4
            scope: None,
            state: Some(state),
            authorization_details,
            issuer_state: Some(issuer_state),
            code_challenge,
            code_challenge_method,
        };

        let url_encoded = to_form_urlencoded_string(&authorization_request)?;
        tracing::trace!(body = %url_encoded, "Pushed authorization request body");

        let response = self
            .client
            .post(pushed_authorization_request_endpoint)
            .header(
                CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            )
            .body(url_encoded)
            .send()
            .await?;
        let status = response.status();
        let text = oid4vc_core::read_text(response)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to read response body from PAR endpoint: {e}"))?;
        tracing::trace!(%status, body = %text, "Pushed authorization response body");

        if !status.is_success() {
            return Err(anyhow::anyhow!(
                "Pushed authorization request failed (HTTP {status}): {text}"
            ));
        }

        let par_response: PushedAuthorizationResponse = serde_json::from_str(&text).map_err(|err| {
            anyhow::anyhow!(
                "Failed to parse pushed authorization response (HTTP {status}, {} bytes): {err}",
                text.len()
            )
        })?;
        tracing::debug!(
            expires_in = par_response.expires_in,
            "Received pushed authorization response"
        );
        Ok(par_response)
    }

    #[tracing::instrument(level = "debug", err, skip(self, _authorization_details))]
    pub async fn get_authorization_code(
        &self,
        authorization_endpoint: Url,
        _authorization_details: Vec<AuthorizationDetailsObject>,
        _code_challenge: Option<String>,
        _code_challenge_method: Option<String>,
        pushed_authorization_response: Option<PushedAuthorizationResponse>,
    ) -> Result<AuthorizationResponse> {
        let client_id = self
            .subject
            .identifier(
                &self
                    .supported_subject_syntax_types
                    .first()
                    .map(ToString::to_string)
                    .ok_or(anyhow!("No supported subject syntax types found."))?,
                *self
                    .proof_signing_alg_values_supported
                    .first()
                    .ok_or_else(|| anyhow!("Wallet does not support any signing algorithms"))?,
            )
            .await?;

        if let Some(pushed_response) = pushed_authorization_response {
            tracing::info!(%authorization_endpoint, %client_id, "Requesting authorization code using PAR request_uri");
            let authorization_request = AuthorizationRequestByReference {
                client_id,
                request_uri: pushed_response.request_uri,
            };

            let response = self
                .client
                .get(authorization_endpoint)
                .form(&authorization_request)
                .send()
                .await?;
            return oid4vc_core::read_json::<AuthorizationResponse>(response).await;
        }

        // TODO: Support regular authorization request without pushed authorization request.
        Err(anyhow!(
            "Authorization code flow without pushed authorization request is not supported yet."
        ))
    }

    #[tracing::instrument(level = "debug", err, skip(self, token_request))]
    pub async fn get_access_token(&self, token_endpoint: Url, token_request: TokenRequest) -> Result<TokenResponse> {
        tracing::info!(%token_endpoint, "Sending token request to token endpoint");
        tracing::trace!(?token_request, "Token request");
        // Not `RequestBuilder::form`: `serde_urlencoded` cannot encode `authorization_details`, which goes as JSON.
        let url_encoded = to_form_urlencoded_string(&token_request)?;
        let response = self
            .client
            .post(token_endpoint)
            .header(
                CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            )
            .body(url_encoded)
            .send()
            .await?;
        let status = response.status();
        let text = oid4vc_core::read_text(response)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to read response body from token endpoint: {e}"))?;
        tracing::trace!(%status, body = %text, "Token response body");

        if !status.is_success() {
            return Err(anyhow::anyhow!("Token request failed (HTTP {status}): {text}"));
        }

        let token_response: TokenResponse = serde_json::from_str(&text).map_err(|e| {
            anyhow::anyhow!(
                "Failed to parse token response (HTTP {status}, {} bytes): {e}",
                text.len()
            )
        })?;
        tracing::debug!("Successfully received token response");
        Ok(token_response)
    }

    // Select supported signing algorithm that matches the Credential Issuer's supported Proof Types.
    // Supplying the `proofs` parameter to the Credential Request is only required when the `proof_types_supported`
    // parameter is present in the Credential Configuration in the Credential Issuer's metadata. However, if the
    // `proof_types_supported` is not present, the Wallet will still provide the `proofs` signed with its own preferred
    // signing algorithm. For more information see: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-credential-request
    #[tracing::instrument(level = "debug", err, skip(self, credential_configuration))]
    fn select_signing_algorithm(
        &self,
        credential_configuration: &CredentialConfigurationsSupportedObject,
        key_reference: ProofKeyReference,
    ) -> Result<JwsAlgorithm> {
        let proof_types_supported = &credential_configuration.proof_types_supported;

        // A proof that names its key by `jwk` carries the key itself, and only the keys of some algorithms can be
        // written as one (EdDSA, ES256 and ML-DSA): the Wallet's other algorithms are left out, in the Wallet's
        // order of preference.
        let mut wallet_algorithms = self.proof_signing_alg_values_supported.iter().filter(|algorithm| {
            key_reference == ProofKeyReference::Kid || oid4vc_core::jwt::JWK_ALGORITHMS.contains(algorithm)
        });

        // If the Credential Issuer does not define any supported Proof Types, then the Wallet will use its own default signing algorithm.
        if proof_types_supported.is_empty() {
            let default_alg = wallet_algorithms
                .next()
                .ok_or(anyhow::anyhow!("Wallet does not support any signing algorithms"))
                .cloned()?;
            tracing::debug!(
                %default_alg,
                "Issuer specified no proof types, using wallet default signing algorithm"
            );
            return Ok(default_alg);
        }

        // Extract the actual signing algorithms if the Credential Issuer supports JWT proof types.
        // TODO: support Proof types other than Jwt.
        let credential_issuer_proof_signing_alg_values_supported = proof_types_supported
            .get(&ProofType::Jwt)
            .map(|proof_type| proof_type.proof_signing_alg_values_supported.clone())
            .ok_or_else(|| anyhow::anyhow!("The Credential Issuer does not support JWT proof types"))?;

        tracing::debug!(
            wallet_algorithms = ?self.proof_signing_alg_values_supported,
            issuer_supported = ?credential_issuer_proof_signing_alg_values_supported,
            "Negotiating proof signing algorithm"
        );

        // Return the first signing algorithm that matches any of the Credential Issuer's supported signing algorithms.
        let selected = wallet_algorithms
            .find(|supported_algorithm| {
                credential_issuer_proof_signing_alg_values_supported
                    .contains(&AlgIdentifier::String(supported_algorithm.to_string()))
            })
            .cloned();

        match selected {
            Some(algorithm) => {
                tracing::debug!(%algorithm, "Selected proof signing algorithm");
                Ok(algorithm)
            }
            None => Err(anyhow::anyhow!("No matching supported signing algorithms found.")),
        }
    }

    /// How the key proof for `credential_configuration` names the Wallet's key. By `kid`, unless the Credential Issuer
    /// binds credentials to none of the Wallet's subject syntax types but does bind them to a JWK
    /// (`cryptographic_binding_methods_supported` has `jwk`): then by `jwk`, the key itself.
    fn select_proof_key_reference(
        &self,
        credential_configuration: &CredentialConfigurationsSupportedObject,
    ) -> ProofKeyReference {
        let binding_methods = &credential_configuration.cryptographic_binding_methods_supported;
        let binds_to_a_supported_syntax_type = binding_methods
            .iter()
            .filter_map(|binding_method| SubjectSyntaxType::from_str(binding_method).ok())
            .any(|binding_method| {
                self.supported_subject_syntax_types
                    .iter()
                    .any(|supported| is_bound_to(supported, &binding_method))
            });

        if !binds_to_a_supported_syntax_type && binding_methods.iter().any(|binding_method| binding_method == "jwk") {
            ProofKeyReference::Jwk
        } else {
            ProofKeyReference::Kid
        }
    }

    #[tracing::instrument(level = "debug", err, skip(self, credential_configuration))]
    fn select_subject_syntax_type(
        &self,
        credential_configuration: &CredentialConfigurationsSupportedObject,
    ) -> Result<SubjectSyntaxType> {
        if !credential_configuration
            .cryptographic_binding_methods_supported
            .is_empty()
            && credential_configuration.proof_types_supported.is_empty()
        {
            return Err(anyhow::anyhow!(
                "Proof types supported must be defined if cryptographic binding methods are defined in the credential configuration."
            ));
        }

        let credential_issuer_cryptographic_binding_methods_supported: Vec<SubjectSyntaxType> =
            credential_configuration
                .cryptographic_binding_methods_supported
                .iter()
                .filter_map(|binding_method| SubjectSyntaxType::from_str(binding_method).ok())
                .collect();

        tracing::debug!(
            wallet_syntax_types = ?self.supported_subject_syntax_types,
            issuer_binding_methods = ?credential_issuer_cryptographic_binding_methods_supported,
            "Negotiating subject syntax type"
        );

        let binding_methods = &credential_issuer_cryptographic_binding_methods_supported;
        let selected = self
            .supported_subject_syntax_types
            .iter()
            .find(|supported_syntax_type| binding_methods.contains(supported_syntax_type))
            // Then one the issuer binds to by the name of its DID method, as `select_proof_key_reference` counts
            // it: the key proof is then signed under a method the issuer binds to.
            .or_else(|| {
                self.supported_subject_syntax_types
                    .iter()
                    .find(|supported_syntax_type| {
                        binding_methods
                            .iter()
                            .any(|binding_method| is_bound_to(supported_syntax_type, binding_method))
                    })
            })
            // If no match is found, use the first supported syntax type as a fallback.
            .or_else(|| self.supported_subject_syntax_types.first())
            .cloned();

        match selected {
            Some(syntax_type) => {
                tracing::debug!(%syntax_type, "Selected subject syntax type");
                Ok(syntax_type)
            }
            None => Err(anyhow::anyhow!("No supported subject syntax types found.")),
        }
    }

    #[tracing::instrument(level = "debug", err, skip(self))]
    pub async fn get_nonce(&self, nonce_endpoint: Url) -> Result<String> {
        tracing::debug!(%nonce_endpoint, "Requesting c_nonce from issuer");
        // The request has no content. Its length is still sent, as for any POST (RFC 9110, Section 8.6): the HTTP
        // client leaves the header out of a request without a body, and some servers then answer 411 Length Required.
        let response = self
            .client
            .post(nonce_endpoint)
            .header(CONTENT_LENGTH, HeaderValue::from_static("0"))
            .send()
            .await?;
        let status = response.status();
        let text = oid4vc_core::read_text(response)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to read response body from nonce endpoint: {e}"))?;
        tracing::trace!(%status, body = %text, "Nonce response body");

        if !status.is_success() {
            return Err(anyhow::anyhow!("Nonce request failed (HTTP {status}): {text}"));
        }

        let NonceResponse { c_nonce } = serde_json::from_str(&text).map_err(|e| {
            anyhow::anyhow!(
                "Failed to parse nonce response (HTTP {status}, {} bytes): {e}",
                text.len()
            )
        })?;

        tracing::debug!("Successfully received c_nonce");
        Ok(c_nonce)
    }

    #[tracing::instrument(level = "debug", err, skip(self, token_response, nonce, credential_configuration))]
    pub async fn get_credential(
        &self,
        credential_issuer_metadata: CredentialIssuerMetadata,
        token_response: &TokenResponse,
        nonce: Option<String>,
        credential_configuration_id: String,
        credential_configuration: &CredentialConfigurationsSupportedObject,
        with_anonymous_access: bool,
    ) -> Result<CredentialResponse> {
        tracing::info!(
            endpoint = %credential_issuer_metadata.credential_endpoint,
            %credential_configuration_id,
            "Requesting credential issuance from issuer"
        );
        let key_reference = self.select_proof_key_reference(credential_configuration);
        let signing_algorithm = self.select_signing_algorithm(credential_configuration, key_reference)?;
        let subject_syntax_type = self.select_subject_syntax_type(credential_configuration)?;
        tracing::debug!(
            %signing_algorithm,
            %subject_syntax_type,
            ?key_reference,
            "Selected proof signing algorithm, syntax type and key reference"
        );

        let mut proof_builder = Proof::builder()
            .proof_type(ProofType::Jwt)
            .algorithm(signing_algorithm)
            .key_reference(key_reference)
            .signer(self.subject.clone());

        if !with_anonymous_access {
            proof_builder = proof_builder.iss(
                self.subject
                    .identifier(&subject_syntax_type.to_string(), signing_algorithm)
                    .await?,
            );
        }

        proof_builder = proof_builder
            .aud(credential_issuer_metadata.credential_issuer.clone())
            .iat(chrono::Utc::now().timestamp());

        if let Some(nonce) = nonce {
            proof_builder = proof_builder.nonce(nonce);
        }

        // TODO: Update ProofBuilder to produce Proofs instead of Proof.
        let single_proof_object = Some(
            proof_builder
                .subject_syntax_type(subject_syntax_type.to_string())
                .build()
                .await?,
        );

        let jwt_string = match single_proof_object {
            Some(Proof::Jwt { jwt, .. }) => jwt,
            _ => return Err(anyhow::anyhow!("No JWT found in proof object")),
        };

        let proofs = Some(Proofs {
            jwt: vec![jwt_string.clone()],
        });

        let credential_request = CredentialRequest {
            credential_identifier_or_credential_configuration_id: credential_to_request(
                token_response,
                &credential_issuer_metadata.credential_issuer,
                credential_configuration_id,
            ),
            proofs,
        };

        tracing::info!("Sending credential request to issuer");
        tracing::trace!(?credential_request, "Credential request");

        // A proof with a `jwk` header has no `kid` to read.
        if key_reference == ProofKeyReference::Kid
            && let Ok((kid, alg)) = oid4vc_core::jwt::extract_header(&jwt_string)
        {
            tracing::debug!(%kid, %alg, "Proof JWT header parameters");
        }

        let response = self
            .client
            .post(credential_issuer_metadata.credential_endpoint)
            .bearer_auth(token_response.access_token.clone())
            .json(&credential_request)
            .send()
            .await?;
        let status = response.status();
        let text = oid4vc_core::read_text(response)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to read response body from credential endpoint: {e}"))?;
        tracing::trace!(%status, body = %text, "Credential response body");

        if !status.is_success() {
            return Err(anyhow::anyhow!("Credential issuance failed (HTTP {status}): {text}"));
        }

        tracing::debug!(%status, "Received credential response from issuer");
        let credential_response: CredentialResponse = serde_json::from_str(&text).map_err(|e| {
            anyhow::anyhow!(
                "Failed to parse credential response (HTTP {status}, {} bytes): {e}",
                text.len()
            )
        })?;
        tracing::info!("Successfully received credential response from issuer");
        Ok(credential_response)
    }

    /// Send an initial Interactive Authorization Request to the IAE endpoint (Section 6.1.1).
    ///
    /// This is similar to a Pushed Authorization Request but adds `interaction_types_supported`
    /// and returns an `InteractiveAuthorizationResponse` indicating the next step.
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(level = "debug", err, skip(self, state, authorization_details, issuer_state))]
    pub async fn send_interactive_authorization_request(
        &self,
        interactive_authorization_endpoint: Url,
        client_id: &str,
        redirect_uri: Option<Url>,
        state: Option<String>,
        authorization_details: Option<Vec<AuthorizationDetailsObject>>,
        issuer_state: Option<String>,
        interaction_types_supported: Vec<InteractionType>,
        code_challenge: Option<String>,
        code_challenge_method: Option<CodeChallengeMethod>,
    ) -> Result<InteractiveAuthorizationResponse> {
        tracing::info!(%interactive_authorization_endpoint, %client_id, "Sending interactive authorization request");
        let request = InteractiveAuthorizationRequest {
            authorization_request: AuthorizationRequest {
                response_type: "code".to_string(),
                client_id: client_id.to_string(),
                redirect_uri,
                // TODO: add support for `scope`, see: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-3.3.4
                scope: None,
                state,
                authorization_details,
                issuer_state,
                code_challenge,
                code_challenge_method,
            },
            interaction_types_supported: InteractiveAuthorizationRequest::interaction_types_to_string(
                &interaction_types_supported,
            ),
        };

        let url_encoded = to_form_urlencoded_string(&request)?;
        tracing::trace!(body = %url_encoded, "Interactive authorization request body");

        let response = self
            .client
            .post(interactive_authorization_endpoint)
            .header(
                CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            )
            .body(url_encoded)
            .send()
            .await?;
        let status = response.status();
        let text = oid4vc_core::read_text(response).await.map_err(|e| {
            anyhow::anyhow!("Failed to read response body from interactive authorization endpoint: {e}")
        })?;
        tracing::trace!(%status, body = %text, "Interactive authorization response body");

        if !status.is_success() {
            return Err(anyhow::anyhow!(
                "Interactive authorization request failed (HTTP {status}): {text}"
            ));
        }

        let ia_response: InteractiveAuthorizationResponse = serde_json::from_str(&text).map_err(|err| {
            anyhow::anyhow!(
                "Failed to parse interactive authorization response (HTTP {status}, {} bytes): {err}",
                text.len()
            )
        })?;
        tracing::debug!(
            auth_session_present = ia_response.auth_session.is_some(),
            openid4vp_request_present = ia_response.openid4vp_request.is_some(),
            "Received interactive authorization response"
        );
        Ok(ia_response)
    }

    /// Send a follow-up Interactive Authorization Request (Section 6.1.2).
    ///
    /// This is used after receiving a `require_interaction` response to submit the
    /// result of the interaction (e.g., an OpenID4VP presentation response).
    #[tracing::instrument(level = "debug", err, skip(self, follow_up))]
    pub async fn send_interactive_authorization_follow_up(
        &self,
        interactive_authorization_endpoint: Url,
        follow_up: InteractiveAuthorizationFollowUpRequest,
    ) -> Result<InteractiveAuthorizationResponse> {
        tracing::info!(%interactive_authorization_endpoint, "Sending interactive authorization follow-up");
        let url_encoded = to_form_urlencoded_string(&follow_up)?;
        tracing::trace!(body = %url_encoded, "Interactive authorization follow-up body");

        let response = self
            .client
            .post(interactive_authorization_endpoint)
            .header(
                CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            )
            .body(url_encoded)
            .send()
            .await?;
        let status = response.status();
        let text = oid4vc_core::read_text(response).await.map_err(|e| {
            anyhow::anyhow!("Failed to read response body from interactive authorization endpoint: {e}")
        })?;
        tracing::trace!(%status, body = %text, "Interactive authorization follow-up response body");

        if !status.is_success() {
            return Err(anyhow::anyhow!(
                "Interactive authorization follow-up failed (HTTP {status}): {text}"
            ));
        }

        let ia_response: InteractiveAuthorizationResponse = serde_json::from_str(&text).map_err(|err| {
            anyhow::anyhow!(
                "Failed to parse interactive authorization follow-up response (HTTP {status}, {} bytes): {err}",
                text.len()
            )
        })?;
        tracing::debug!(
            auth_session_present = ia_response.auth_session.is_some(),
            openid4vp_request_present = ia_response.openid4vp_request.is_some(),
            "Received interactive authorization follow-up response"
        );
        Ok(ia_response)
    }

    #[tracing::instrument(level = "debug", err, skip(self, access_token))]
    pub async fn send_notification_request(
        &self,
        notification_endpoint: Url,
        notification_id: String,
        access_token: String,
        event: NotificationEvent,
        event_description: Option<String>,
    ) -> Result<()> {
        tracing::info!(%notification_endpoint, %notification_id, ?event, "Sending notification request to issuer");
        let notification_request = NotificationRequest {
            notification_id,
            event,
            event_description,
        };
        let response = self
            .client
            .post(notification_endpoint)
            .bearer_auth(access_token)
            .json(&notification_request)
            .send()
            .await?;
        let status = response.status();

        if status == 204 || status == 200 {
            tracing::debug!(%status, "Notification request acknowledged");
            Ok(())
        } else {
            let text = oid4vc_core::read_text(response).await.unwrap_or_default();
            Err(anyhow!("Failed to send notification (HTTP {status}): {text}"))
        }
    }
}

/// Whether an issuer that binds credentials to `binding_method` binds them to the Wallet's `supported` syntax type. A
/// DID method is compared by its name: an issuer binding to `did:web` binds to the Wallet's `did:web:example`, and
/// the other way round.
fn is_bound_to(supported: &SubjectSyntaxType, binding_method: &SubjectSyntaxType) -> bool {
    match (supported, binding_method) {
        (SubjectSyntaxType::Did(supported), SubjectSyntaxType::Did(binding_method)) => {
            supported.method_name() == binding_method.method_name()
        }
        (supported, binding_method) => supported == binding_method,
    }
}

/// `client` with the retries every request of the wallet gets.
fn with_retries(client: ClientBuilder) -> ClientWithMiddleware {
    let retry_policy = ExponentialBackoff::builder().build_with_max_retries(2);
    client
        .with(RetryTransientMiddleware::new_with_policy(retry_policy))
        .build()
}

/// What a Credential Request names (OpenID4VCI 1.0, Section 8.2): a `credential_identifier` the Token Response returned
/// for the Credential Configuration in its `authorization_details`, else the `credential_configuration_id`, which
/// "MUST NOT be used" once `credential_identifiers` were returned. Details with `locations` count only when they name
/// the Credential Issuer, as written: the identifiers of another issuer's Credential Datasets are not this one's.
fn credential_to_request(
    token_response: &TokenResponse,
    credential_issuer: &CredentialIssuerIdentifier,
    credential_configuration_id: String,
) -> CredentialIdentifierOrCredentialConfigurationId {
    token_response
        .authorization_details
        .iter()
        .flatten()
        .filter(|details| details.credential_configuration_id == credential_configuration_id)
        .filter(|details| {
            details
                .locations
                .as_ref()
                .is_none_or(|locations| locations.contains(credential_issuer))
        })
        .find_map(|details| details.credential_identifiers.as_ref()?.first().cloned())
        .map(CredentialIdentifierOrCredentialConfigurationId::CredentialIdentifier)
        .unwrap_or(
            CredentialIdentifierOrCredentialConfigurationId::CredentialConfigurationId(credential_configuration_id),
        )
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::proof::KeyProofMetadata;
    use oid4vc_core::test_utils::TestSubject;
    use std::{collections::HashMap, sync::Arc};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };

    fn configuration_binding_to(binding_methods: &[&str]) -> CredentialConfigurationsSupportedObject {
        CredentialConfigurationsSupportedObject {
            cryptographic_binding_methods_supported: binding_methods.iter().map(ToString::to_string).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn key_proof_names_the_key_by_jwk_only_for_an_issuer_binding_to_jwk_and_no_supported_syntax_type() {
        let wallet: Wallet = Wallet::new(
            Arc::new(TestSubject::default()),
            vec!["did:test"],
            vec![JwsAlgorithm::EdDSA],
        )
        .unwrap();
        let key_reference =
            |binding_methods: &[&str]| wallet.select_proof_key_reference(&configuration_binding_to(binding_methods));

        // As before: no binding methods, one of the Wallet's, or none the Wallet knows.
        assert_eq!(key_reference(&[]), ProofKeyReference::Kid);
        assert_eq!(key_reference(&["did:test"]), ProofKeyReference::Kid);
        assert_eq!(key_reference(&["cose_key"]), ProofKeyReference::Kid);
        // An issuer that takes both gets the Wallet's own syntax type.
        assert_eq!(key_reference(&["jwk", "did:test"]), ProofKeyReference::Kid);

        assert_eq!(key_reference(&["jwk"]), ProofKeyReference::Jwk);
        assert_eq!(key_reference(&["jwk", "cose_key", "did:other"]), ProofKeyReference::Jwk);

        // A DID method matches by its name, with or without a namespace on either side.
        assert_eq!(key_reference(&["jwk", "did:test:namespace"]), ProofKeyReference::Kid);
        let wallet: Wallet = Wallet::new(
            Arc::new(TestSubject::default()),
            vec!["did:test:namespace"],
            vec![JwsAlgorithm::EdDSA],
        )
        .unwrap();
        assert_eq!(
            wallet.select_proof_key_reference(&configuration_binding_to(&["jwk", "did:test"])),
            ProofKeyReference::Kid
        );
        assert_eq!(
            wallet.select_proof_key_reference(&configuration_binding_to(&["jwk", "did:other"])),
            ProofKeyReference::Jwk
        );
    }

    #[test]
    fn subject_syntax_type_is_one_the_issuer_binds_to_whenever_the_key_is_named_by_kid_for_it() {
        let wallet_with = |syntax_types: Vec<&str>| -> Wallet {
            Wallet::new(
                Arc::new(TestSubject::default()),
                syntax_types,
                vec![JwsAlgorithm::EdDSA],
            )
            .unwrap()
        };
        let selected = |wallet: &Wallet, binding_methods: &[&str]| {
            let configuration = CredentialConfigurationsSupportedObject {
                proof_types_supported: HashMap::from_iter(vec![(
                    ProofType::Jwt,
                    KeyProofMetadata {
                        proof_signing_alg_values_supported: vec![AlgIdentifier::String("EdDSA".to_string())],
                    },
                )]),
                ..configuration_binding_to(binding_methods)
            };
            (
                wallet.select_proof_key_reference(&configuration),
                wallet.select_subject_syntax_type(&configuration).unwrap().to_string(),
            )
        };

        // The issuer binds to the Wallet's second syntax type by the name of its DID method: the proof is a `kid`
        // proof, and under that syntax type, not under the Wallet's first one.
        let wallet = wallet_with(vec!["did:other", "did:test:namespace"]);
        assert_eq!(
            selected(&wallet, &["jwk", "did:test"]),
            (ProofKeyReference::Kid, "did:test:namespace".to_string())
        );

        // An exact match goes first, whatever the order of the Wallet's syntax types.
        let wallet = wallet_with(vec!["did:test:namespace", "did:test"]);
        assert_eq!(
            selected(&wallet, &["did:test"]),
            (ProofKeyReference::Kid, "did:test".to_string())
        );

        // As before: with nothing the issuer binds to, the Wallet's first syntax type.
        let wallet = wallet_with(vec!["did:other", "did:test"]);
        assert_eq!(
            selected(&wallet, &["cose_key"]),
            (ProofKeyReference::Kid, "did:other".to_string())
        );
        assert_eq!(
            selected(&wallet, &["jwk"]),
            (ProofKeyReference::Jwk, "did:other".to_string())
        );
    }

    /// A client for the mock servers, which run on 127.0.0.1 over plain `http`: the default client refuses both.
    fn local_http_client() -> reqwest::Client {
        // Installs the `ring` provider that `reqwest::Client::new` needs.
        let _ = oid4vc_core::http_client();
        reqwest::Client::new()
    }

    #[tokio::test]
    async fn nonce_request_has_a_content_length_of_zero() {
        let wallet: Wallet = Wallet::new(
            Arc::new(TestSubject::default()),
            vec!["did:test"],
            vec![JwsAlgorithm::EdDSA],
        )
        .unwrap()
        .with_http_client(local_http_client());

        let mock_server = MockServer::start().await;

        // A server that insists on the length of the content, as some do for every POST.
        Mock::given(method("POST"))
            .and(path("/nonce"))
            .and(header("content-length", "0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "c_nonce": "n-0S6_WzA2Mj" })))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/nonce"))
            .respond_with(ResponseTemplate::new(411))
            .with_priority(10)
            .mount(&mock_server)
            .await;

        let nonce_endpoint = format!("{}/nonce", mock_server.uri()).parse().unwrap();
        assert_eq!(wallet.get_nonce(nonce_endpoint).await.unwrap(), "n-0S6_WzA2Mj");
    }

    #[tokio::test]
    async fn the_default_client_refuses_a_non_public_address() {
        let wallet = Wallet::new(
            Arc::new(TestSubject::default()),
            vec!["did:test"],
            vec![JwsAlgorithm::EdDSA],
        )
        .unwrap();

        let error = wallet
            .get_nonce("https://10.0.0.1/nonce".parse().unwrap())
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("is not a public address"), "{error:#}");
    }

    #[tokio::test]
    async fn a_credential_offer_uri_that_cannot_be_fetched_is_left_out_of_the_error() {
        const SECRET: &str = "s3cr3t-pre-authorized-offer";
        let wallet: Wallet = Wallet::new(
            Arc::new(TestSubject::default()),
            vec!["did:test"],
            vec![JwsAlgorithm::EdDSA],
        )
        .unwrap();
        for (credential_offer_uri, cause) in [
            (
                format!("http://issuer.example/offer/{SECRET}?id={SECRET}"),
                "URL scheme is not allowed",
            ),
            (
                format!("https://127.0.0.1/offer/{SECRET}?id={SECRET}"),
                "`127.0.0.1` is not a public address",
            ),
        ] {
            let error = wallet
                .get_credential_offer(credential_offer_uri.parse().unwrap())
                .await
                .unwrap_err();
            let error = format!("{error:#}");
            assert!(error.starts_with("Could not fetch the Credential Offer"), "{error}");
            assert!(error.contains(cause), "{error}");
            for part in [SECRET, "id=", "/offer/", "for url"] {
                assert!(!error.contains(part), "{part:?} in {error}");
            }
        }
    }

    #[tokio::test]
    async fn requests_go_through_the_client_given_with_with_http_client() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-wallet-client", reqwest::header::HeaderValue::from_static("yes"));
        let wallet = Wallet::new(
            Arc::new(TestSubject::default()),
            vec!["did:test"],
            vec![JwsAlgorithm::EdDSA],
        )
        .unwrap()
        .with_http_client(reqwest::Client::builder().default_headers(headers).build().unwrap());

        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/nonce"))
            .and(header("x-wallet-client", "yes"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "c_nonce": "n-0S6_WzA2Mj" })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let nonce_endpoint = format!("{}/nonce", mock_server.uri()).parse().unwrap();
        assert_eq!(wallet.get_nonce(nonce_endpoint).await.unwrap(), "n-0S6_WzA2Mj");
    }

    /// The `aud` of the key proof the wallet sends for an issuer whose metadata names it `credential_issuer`.
    async fn proof_audience_for(credential_issuer: &str, credential_endpoint: &str) -> serde_json::Value {
        let wallet: Wallet = Wallet::new(
            Arc::new(TestSubject::default()),
            vec!["did:test"],
            vec![JwsAlgorithm::EdDSA],
        )
        .unwrap()
        .with_http_client(local_http_client());
        let metadata: CredentialIssuerMetadata = serde_json::from_value(serde_json::json!({
            "credential_issuer": credential_issuer,
            "credential_endpoint": credential_endpoint,
        }))
        .unwrap();
        let token_response = TokenResponse {
            access_token: "access-token".to_string(),
            token_type: "bearer".to_string(),
            expires_in: None,
            refresh_token: None,
            scope: None,
            authorization_details: None,
        };

        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/credential"))
            .respond_with(ResponseTemplate::new(400))
            .mount(&mock_server)
            .await;
        let metadata = CredentialIssuerMetadata {
            credential_endpoint: format!("{}/credential", mock_server.uri()).parse().unwrap(),
            ..metadata
        };

        // The issuer's answer does not matter here, only what the wallet sent.
        let _ = wallet
            .get_credential(
                metadata,
                &token_response,
                None,
                "configuration".to_string(),
                &CredentialConfigurationsSupportedObject::default(),
                false,
            )
            .await;

        let requests = mock_server.received_requests().await.unwrap();
        let request: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        let proof = request["proofs"]["jwt"][0].as_str().unwrap();
        let claims = oid4vc_core::utils::jwt::get_unverified_jwt_claims(&serde_json::json!(proof)).unwrap();
        claims["aud"].clone()
    }

    #[tokio::test]
    async fn proof_audience_is_the_credential_issuer_identifier_as_the_metadata_has_it() {
        // "aud: REQUIRED (string). The value of this claim MUST be the Credential Issuer Identifier." (Appendix F.1)
        for identifier in [
            "https://credential-issuer.example.com",
            "https://credential-issuer.example.com/",
            "https://credential-issuer.example.com/tenant",
        ] {
            assert_eq!(
                proof_audience_for(identifier, "https://credential-issuer.example.com/credential").await,
                serde_json::json!(identifier)
            );
        }
    }

    /// The Credential Request body the wallet sends for `configuration` after a Token Response with
    /// `authorization_details`.
    async fn credential_request_after(authorization_details: Option<serde_json::Value>) -> serde_json::Value {
        credential_request_to("https://example.com", authorization_details).await
    }

    /// The same, for the Credential Issuer `credential_issuer`.
    async fn credential_request_to(
        credential_issuer: &str,
        authorization_details: Option<serde_json::Value>,
    ) -> serde_json::Value {
        let wallet: Wallet = Wallet::new(
            Arc::new(TestSubject::default()),
            vec!["did:test"],
            vec![JwsAlgorithm::EdDSA],
        )
        .unwrap()
        .with_http_client(local_http_client());
        let mut token_response = serde_json::json!({ "access_token": "access-token", "token_type": "bearer" });
        if let Some(authorization_details) = authorization_details {
            token_response["authorization_details"] = authorization_details;
        }
        let token_response: TokenResponse = serde_json::from_value(token_response).unwrap();

        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/credential"))
            .respond_with(ResponseTemplate::new(400))
            .mount(&mock_server)
            .await;
        let metadata = CredentialIssuerMetadata {
            credential_issuer: credential_issuer.parse().unwrap(),
            credential_endpoint: format!("{}/credential", mock_server.uri()).parse().unwrap(),
            ..Default::default()
        };

        // The issuer's answer does not matter here, only what the wallet sent.
        let _ = wallet
            .get_credential(
                metadata,
                &token_response,
                None,
                "configuration".to_string(),
                &CredentialConfigurationsSupportedObject::default(),
                false,
            )
            .await;

        let requests = mock_server.received_requests().await.unwrap();
        serde_json::from_slice(&requests[0].body).unwrap()
    }

    #[tokio::test]
    async fn credential_request_names_the_credential_identifier_the_token_response_returned() {
        // "credential_identifier: REQUIRED when an Authorization Details of type openid_credential was returned from
        // the Token Response. [...] When this parameter is used, the credential_configuration_id MUST NOT be
        // present." (Section 8.2)
        let request = credential_request_after(Some(serde_json::json!([
            {
                "type": "openid_credential",
                "credential_configuration_id": "other",
                "credential_identifiers": ["other-dataset"]
            },
            {
                "type": "openid_credential",
                "credential_configuration_id": "configuration",
                "credential_identifiers": ["dataset-1", "dataset-2"]
            }
        ])))
        .await;
        assert_eq!(request["credential_identifier"], "dataset-1");
        assert!(request.get("credential_configuration_id").is_none());
    }

    #[tokio::test]
    async fn credential_request_names_a_credential_identifier_for_the_credential_issuer_only() {
        let authorization_details = serde_json::json!([
            {
                "type": "openid_credential",
                "locations": ["https://issuer-a.example.com"],
                "credential_configuration_id": "configuration",
                "credential_identifiers": ["dataset-a"]
            },
            {
                "type": "openid_credential",
                "locations": ["https://issuer-b.example.com"],
                "credential_configuration_id": "configuration",
                "credential_identifiers": ["dataset-b"]
            }
        ]);
        let request = credential_request_to("https://issuer-b.example.com", Some(authorization_details.clone())).await;
        assert_eq!(request["credential_identifier"], "dataset-b");

        // Details for other Credential Issuers only: the configuration, as without identifiers.
        let request = credential_request_to("https://issuer-c.example.com", Some(authorization_details)).await;
        assert_eq!(request["credential_configuration_id"], "configuration");
        assert!(request.get("credential_identifier").is_none());
    }

    #[tokio::test]
    async fn credential_request_names_the_configuration_without_credential_identifiers_for_it() {
        // "credential_configuration_id: REQUIRED if a credential_identifiers parameter was not returned from the Token
        // Response as part of the authorization_details parameter." (Section 8.2)
        for authorization_details in [
            None,
            Some(serde_json::json!([])),
            Some(serde_json::json!([{
                "type": "openid_credential",
                "credential_configuration_id": "other",
                "credential_identifiers": ["other-dataset"]
            }])),
        ] {
            let request = credential_request_after(authorization_details).await;
            assert_eq!(request["credential_configuration_id"], "configuration");
            assert!(request.get("credential_identifier").is_none());
        }
    }

    #[test]
    fn select_signing_algorithm_returns_first_supported_signing_algorithm_when_no_proof_types_supported() {
        // Create a new Wallet.
        let wallet: Wallet = Wallet::new(
            Arc::new(TestSubject::default()),
            vec!["did:test"],
            vec![JwsAlgorithm::EdDSA],
        )
        .unwrap();

        let signing_algorithm = wallet
            // The Credential Issuer does not supply the `proof_types_supported` parameter, so the Wallet will use its own
            // preferred signing algorithm
            .select_signing_algorithm(
                &CredentialConfigurationsSupportedObject::default(),
                ProofKeyReference::Kid,
            )
            .unwrap();

        assert_eq!(signing_algorithm, JwsAlgorithm::EdDSA);
    }

    #[test]
    fn select_signing_algorithm_returns_error_when_it_cannot_find_matching_signing_algorithm() {
        // Create a new Wallet.
        let wallet: Wallet = Wallet::new(
            Arc::new(TestSubject::default()),
            vec!["did:test"],
            vec![JwsAlgorithm::EdDSA],
        )
        .unwrap();

        let error = wallet
            .select_signing_algorithm(
                &CredentialConfigurationsSupportedObject {
                    proof_types_supported: HashMap::from_iter(vec![(
                        ProofType::Jwt,
                        KeyProofMetadata {
                            // This proof signing algorithm will not match any of the Wallet's supported signing algorithms.
                            proof_signing_alg_values_supported: vec![AlgIdentifier::String("RS256".to_string())],
                        },
                    )]),
                    ..Default::default()
                },
                ProofKeyReference::Kid,
            )
            .unwrap_err()
            .to_string();

        assert_eq!(error, "No matching supported signing algorithms found.");
    }

    #[test]
    fn select_signing_algorithm_returns_matching_signing_algorithm() {
        // Create a new Wallet.
        let wallet: Wallet = Wallet::new(
            Arc::new(TestSubject::default()),
            vec!["did:test"],
            vec![JwsAlgorithm::EdDSA],
        )
        .unwrap();

        let signing_algorithm = wallet
            .select_signing_algorithm(
                &CredentialConfigurationsSupportedObject {
                    proof_types_supported: HashMap::from_iter(vec![(
                        // This Proof Type is supported by the Wallet
                        ProofType::Jwt,
                        KeyProofMetadata {
                            // This proof signing algorithm will match the Wallet's supported signing algorithms.
                            proof_signing_alg_values_supported: vec![AlgIdentifier::String("EdDSA".to_string())],
                        },
                    )]),
                    ..Default::default()
                },
                ProofKeyReference::Kid,
            )
            .unwrap();

        assert_eq!(signing_algorithm, JwsAlgorithm::EdDSA);
    }

    #[test]
    fn select_signing_algorithm_for_a_jwk_proof_skips_algorithms_whose_keys_have_no_jwk_form() {
        // A Wallet that prefers an algorithm whose key cannot be sent as a `jwk`.
        let wallet: Wallet = Wallet::new(
            Arc::new(TestSubject::default()),
            vec!["did:test"],
            vec![JwsAlgorithm::RS256, JwsAlgorithm::ES256],
        )
        .unwrap();
        let taking = |algorithms: &[&str]| CredentialConfigurationsSupportedObject {
            proof_types_supported: HashMap::from_iter(vec![(
                ProofType::Jwt,
                KeyProofMetadata {
                    proof_signing_alg_values_supported: algorithms
                        .iter()
                        .map(|algorithm| AlgIdentifier::String(algorithm.to_string()))
                        .collect(),
                },
            )]),
            ..Default::default()
        };
        let select = |credential_configuration: &CredentialConfigurationsSupportedObject, key_reference| {
            wallet.select_signing_algorithm(credential_configuration, key_reference)
        };

        // A `kid` proof keeps the Wallet's order of preference.
        let both = taking(&["RS256", "ES256"]);
        assert_eq!(select(&both, ProofKeyReference::Kid).unwrap(), JwsAlgorithm::RS256);
        assert_eq!(select(&both, ProofKeyReference::Jwk).unwrap(), JwsAlgorithm::ES256);

        // Also when the Credential Issuer names no algorithms.
        let any = CredentialConfigurationsSupportedObject::default();
        assert_eq!(select(&any, ProofKeyReference::Kid).unwrap(), JwsAlgorithm::RS256);
        assert_eq!(select(&any, ProofKeyReference::Jwk).unwrap(), JwsAlgorithm::ES256);

        // An issuer taking only the other algorithm gets no `jwk` proof.
        assert!(select(&taking(&["RS256"]), ProofKeyReference::Jwk).is_err());
    }

    #[tokio::test]
    async fn get_authorization_code_without_a_signing_algorithm_is_an_error() {
        let wallet: Wallet = Wallet::new(Arc::new(TestSubject::default()), vec!["did:test"], vec![]).unwrap();

        let error = wallet
            .get_authorization_code(
                "https://example.com/authorize".parse().unwrap(),
                vec![],
                None,
                None,
                None,
            )
            .await
            .unwrap_err();

        assert_eq!(error.to_string(), "Wallet does not support any signing algorithms");
    }

    #[test]
    fn select_signing_algorithm_takes_ml_dsa_when_the_wallet_and_the_issuer_list_it() {
        let wallet_preferring = |algorithms: Vec<JwsAlgorithm>| -> Wallet {
            Wallet::new(Arc::new(TestSubject::default()), vec!["did:test"], algorithms).unwrap()
        };
        let taking = |algorithms: &[&str]| CredentialConfigurationsSupportedObject {
            proof_types_supported: HashMap::from_iter(vec![(
                ProofType::Jwt,
                KeyProofMetadata {
                    proof_signing_alg_values_supported: algorithms
                        .iter()
                        .map(|algorithm| AlgIdentifier::String(algorithm.to_string()))
                        .collect(),
                },
            )]),
            ..Default::default()
        };

        // The Wallet's order of preference decides, whatever the order of the Credential Issuer's list.
        let post_quantum_first = wallet_preferring(vec![JwsAlgorithm::MlDsa65, JwsAlgorithm::EdDSA]);
        for listed in [&["EdDSA", "ML-DSA-65"], &["ML-DSA-65", "EdDSA"]] {
            assert_eq!(
                post_quantum_first
                    .select_signing_algorithm(&taking(listed), ProofKeyReference::Kid)
                    .unwrap(),
                JwsAlgorithm::MlDsa65
            );
        }
        let classical_first = wallet_preferring(vec![JwsAlgorithm::EdDSA, JwsAlgorithm::MlDsa87]);
        for (listed, selected) in [
            (&["ML-DSA-87"][..], JwsAlgorithm::MlDsa87),
            (&["ML-DSA-87", "EdDSA"][..], JwsAlgorithm::EdDSA),
        ] {
            assert_eq!(
                classical_first
                    .select_signing_algorithm(&taking(listed), ProofKeyReference::Kid)
                    .unwrap(),
                selected
            );
        }

        // Another parameter set is another algorithm.
        assert!(
            wallet_preferring(vec![JwsAlgorithm::MlDsa44])
                .select_signing_algorithm(&taking(&["ML-DSA-65", "ML-DSA-87"]), ProofKeyReference::Kid)
                .is_err()
        );
    }

    /// A proof that names its key by `jwk` is signed with ML-DSA under the same rule as one that names it by `kid`:
    /// the first algorithm of the Wallet that the Credential Issuer lists.
    #[test]
    fn select_signing_algorithm_takes_ml_dsa_for_a_jwk_proof_when_the_wallet_and_the_issuer_list_it() {
        let wallet_preferring = |algorithms: Vec<JwsAlgorithm>| -> Wallet {
            Wallet::new(Arc::new(TestSubject::default()), vec!["did:test"], algorithms).unwrap()
        };
        let taking = |algorithms: &[&str]| CredentialConfigurationsSupportedObject {
            proof_types_supported: HashMap::from_iter(vec![(
                ProofType::Jwt,
                KeyProofMetadata {
                    proof_signing_alg_values_supported: algorithms
                        .iter()
                        .map(|algorithm| AlgIdentifier::String(algorithm.to_string()))
                        .collect(),
                },
            )]),
            ..Default::default()
        };
        let select = |wallet: &Wallet, listed: &[&str]| {
            wallet
                .select_signing_algorithm(&taking(listed), ProofKeyReference::Jwk)
                .ok()
        };

        // Each parameter set, for a Wallet that has no other algorithm.
        for (algorithm, name) in [
            (JwsAlgorithm::MlDsa44, "ML-DSA-44"),
            (JwsAlgorithm::MlDsa65, "ML-DSA-65"),
            (JwsAlgorithm::MlDsa87, "ML-DSA-87"),
        ] {
            let wallet = wallet_preferring(vec![algorithm]);
            assert_eq!(select(&wallet, &[name]), Some(algorithm));
            assert_eq!(select(&wallet, &["EdDSA", name]), Some(algorithm));
            // A Credential Issuer that names no algorithms gets the Wallet's first.
            assert_eq!(
                wallet
                    .select_signing_algorithm(
                        &CredentialConfigurationsSupportedObject::default(),
                        ProofKeyReference::Jwk
                    )
                    .unwrap(),
                algorithm
            );
            // Not listed by the Credential Issuer: no proof, and another parameter set is another algorithm.
            assert_eq!(select(&wallet, &["EdDSA", "ES256"]), None);
            let others: Vec<&str> = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
                .into_iter()
                .filter(|other| *other != name)
                .collect();
            assert_eq!(select(&wallet, &others), None);
        }

        // The Wallet's order of preference decides, whatever the order of the Credential Issuer's list.
        let post_quantum_first = wallet_preferring(vec![JwsAlgorithm::MlDsa65, JwsAlgorithm::EdDSA]);
        assert_eq!(
            select(&post_quantum_first, &["EdDSA", "ML-DSA-65"]),
            Some(JwsAlgorithm::MlDsa65)
        );
        assert_eq!(
            select(&post_quantum_first, &["ML-DSA-65", "EdDSA"]),
            Some(JwsAlgorithm::MlDsa65)
        );
        // Not listed by the Credential Issuer: the next algorithm of the Wallet.
        assert_eq!(
            select(&post_quantum_first, &["EdDSA", "ML-DSA-87"]),
            Some(JwsAlgorithm::EdDSA)
        );
        let classical_first = wallet_preferring(vec![JwsAlgorithm::ES256, JwsAlgorithm::MlDsa87]);
        assert_eq!(
            select(&classical_first, &["ML-DSA-87", "ES256"]),
            Some(JwsAlgorithm::ES256)
        );
        assert_eq!(select(&classical_first, &["ML-DSA-87"]), Some(JwsAlgorithm::MlDsa87));

        // An algorithm whose key has no `jwk` form here is still left out, and ML-DSA taken after it.
        let rsa_first = wallet_preferring(vec![JwsAlgorithm::RS256, JwsAlgorithm::MlDsa44]);
        assert_eq!(select(&rsa_first, &["RS256", "ML-DSA-44"]), Some(JwsAlgorithm::MlDsa44));
        assert_eq!(select(&rsa_first, &["RS256"]), None);
    }

    /// The Wallet signs its key proof with ML-DSA-65 for a Credential Issuer that takes it, and the Credential Issuer
    /// validates the proof with the key its `kid` names.
    #[tokio::test]
    async fn the_wallet_signs_its_key_proof_with_ml_dsa_and_the_issuer_validates_it() {
        use crate::credential_issuer::{CredentialIssuer, ProofKey};
        use oid4vc_core::{Validator, test_utils::KeyStoreSubject};

        let subject = Arc::new(
            KeyStoreSubject::new("did:test:123", "key-1", JwsAlgorithm::MlDsa65)
                .await
                .unwrap(),
        );
        let wallet: Wallet = Wallet::new(
            subject.clone(),
            vec!["did:test"],
            vec![JwsAlgorithm::MlDsa65, JwsAlgorithm::EdDSA],
        )
        .unwrap()
        .with_http_client(local_http_client());
        let credential_configuration = CredentialConfigurationsSupportedObject {
            cryptographic_binding_methods_supported: vec!["did:test".to_string()],
            proof_types_supported: HashMap::from_iter(vec![(
                ProofType::Jwt,
                KeyProofMetadata {
                    proof_signing_alg_values_supported: ["ES256", "ML-DSA-65"]
                        .map(|algorithm| AlgIdentifier::String(algorithm.to_string()))
                        .to_vec(),
                },
            )]),
            ..Default::default()
        };

        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/credential"))
            .respond_with(ResponseTemplate::new(400))
            .mount(&mock_server)
            .await;
        let metadata: CredentialIssuerMetadata = serde_json::from_value(serde_json::json!({
            "credential_issuer": "https://credential-issuer.example.com",
            "credential_endpoint": format!("{}/credential", mock_server.uri()),
        }))
        .unwrap();
        let token_response = TokenResponse {
            access_token: "access-token".to_string(),
            token_type: "bearer".to_string(),
            expires_in: None,
            refresh_token: None,
            scope: None,
            authorization_details: None,
        };

        // The issuer's answer does not matter here, only what the wallet sent.
        let _ = wallet
            .get_credential(
                metadata.clone(),
                &token_response,
                Some("LarRGSbmUPYtRYO6BQ4yn8".to_string()),
                "configuration".to_string(),
                &credential_configuration,
                false,
            )
            .await;
        let requests = mock_server.received_requests().await.unwrap();
        let request: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        let proofs: crate::proofs::Proofs = serde_json::from_value(request["proofs"].clone()).unwrap();
        let (kid, algorithm) = oid4vc_core::jwt::extract_header(&proofs.jwt[0]).unwrap();
        assert_eq!((kid.as_str(), algorithm.as_str()), ("did:test:123#key-1", "ML-DSA-65"));

        let credential_issuer = CredentialIssuer {
            subject: Arc::new(TestSubject::default()),
            metadata: CredentialIssuerMetadata {
                credential_configurations_supported: HashMap::from_iter(vec![(
                    "configuration".to_string(),
                    credential_configuration,
                )]),
                ..metadata
            },
            authorization_server_metadata: Default::default(),
        };
        let validated = credential_issuer
            .validate_proofs_for_configuration(
                proofs,
                Validator::Subject(subject),
                "configuration",
                &[JwsAlgorithm::MlDsa65],
            )
            .await
            .unwrap();
        assert_eq!(validated[0].key, ProofKey::Kid("did:test:123#key-1".to_string()));
        assert_eq!(
            validated[0].proof_of_possession.nonce.as_deref(),
            Some("LarRGSbmUPYtRYO6BQ4yn8")
        );
    }

    /// A Wallet whose only key is an ML-DSA key proves it by value to a Credential Issuer that binds to a JWK: the
    /// proof carries the `AKP` key (RFC 9964), and the Credential Issuer validates the proof with it.
    #[tokio::test]
    async fn the_wallet_names_its_ml_dsa_key_by_jwk_and_the_issuer_validates_the_proof() {
        use crate::credential_issuer::{CredentialIssuer, ProofKey};
        use oid4vc_core::{Validator, test_utils::KeyStoreSubject};

        // The length of the public key and of the signature (RFC 9964, Table 1).
        for (algorithm, public_key_length, signature_length) in [
            (JwsAlgorithm::MlDsa44, 1312, 2420),
            (JwsAlgorithm::MlDsa65, 1952, 3309),
            (JwsAlgorithm::MlDsa87, 2592, 4627),
        ] {
            let subject = Arc::new(KeyStoreSubject::new("did:test:123", "key-1", algorithm).await.unwrap());
            let wallet: Wallet = Wallet::new(subject.clone(), vec!["did:test"], vec![algorithm])
                .unwrap()
                .with_http_client(local_http_client());
            let credential_configuration = CredentialConfigurationsSupportedObject {
                cryptographic_binding_methods_supported: vec!["jwk".to_string()],
                proof_types_supported: HashMap::from_iter(vec![(
                    ProofType::Jwt,
                    KeyProofMetadata {
                        proof_signing_alg_values_supported: ["ES256", algorithm.as_str()]
                            .map(|algorithm| AlgIdentifier::String(algorithm.to_string()))
                            .to_vec(),
                    },
                )]),
                ..Default::default()
            };

            let mock_server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/credential"))
                .respond_with(ResponseTemplate::new(400))
                .mount(&mock_server)
                .await;
            let metadata: CredentialIssuerMetadata = serde_json::from_value(serde_json::json!({
                "credential_issuer": "https://credential-issuer.example.com",
                "credential_endpoint": format!("{}/credential", mock_server.uri()),
            }))
            .unwrap();
            let token_response = TokenResponse {
                access_token: "access-token".to_string(),
                token_type: "bearer".to_string(),
                expires_in: None,
                refresh_token: None,
                scope: None,
                authorization_details: None,
            };

            // The issuer's answer does not matter here, only what the wallet sent.
            let _ = wallet
                .get_credential(
                    metadata.clone(),
                    &token_response,
                    Some("LarRGSbmUPYtRYO6BQ4yn8".to_string()),
                    "configuration".to_string(),
                    &credential_configuration,
                    false,
                )
                .await;
            let requests = mock_server.received_requests().await.unwrap();
            assert_eq!(requests.len(), 1, "{algorithm}");
            let request: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
            let proofs: crate::proofs::Proofs = serde_json::from_value(request["proofs"].clone()).unwrap();
            assert_eq!(proofs.jwt.len(), 1);

            let header = serde_json::to_value(oid4vc_core::jwt::decode_header(&proofs.jwt[0]).unwrap()).unwrap();
            let public_key = subject.public_jwk().pub_key().unwrap();
            assert_eq!(
                header,
                serde_json::json!({
                    "alg": algorithm.as_str(),
                    "typ": "openid4vci-proof+jwt",
                    "jwk": { "kty": "AKP", "alg": algorithm.as_str(), "pub": public_key }
                })
            );
            // The proof holds the key and the signature in base64url: four characters for three bytes.
            let base64url_length = |bytes: usize| (bytes * 4).div_ceil(3);
            assert_eq!(public_key.len(), base64url_length(public_key_length));
            let signature = proofs.jwt[0].rsplit('.').next().unwrap();
            assert_eq!(signature.len(), base64url_length(signature_length));
            assert!(proofs.jwt[0].len() > public_key.len() + signature.len());

            let credential_issuer = CredentialIssuer {
                subject: Arc::new(TestSubject::default()),
                metadata: CredentialIssuerMetadata {
                    credential_configurations_supported: HashMap::from_iter(vec![(
                        "configuration".to_string(),
                        credential_configuration,
                    )]),
                    ..metadata
                },
                authorization_server_metadata: Default::default(),
            };
            // The Credential Issuer resolves no key of the Wallet.
            let validated = credential_issuer
                .validate_proofs_for_configuration(
                    proofs,
                    Validator::Subject(Arc::new(TestSubject::default())),
                    "configuration",
                    &[algorithm],
                )
                .await
                .unwrap();
            let ProofKey::Jwk(key) = &validated[0].key else {
                panic!("{algorithm}: the proof names its key by `kid`");
            };
            assert_eq!(serde_json::to_value(key).unwrap(), header["jwk"]);
            assert_eq!(
                key.thumbprint_sha256().unwrap(),
                subject.public_jwk().thumbprint_sha256().unwrap()
            );
            assert_eq!(
                validated[0].proof_of_possession.nonce.as_deref(),
                Some("LarRGSbmUPYtRYO6BQ4yn8")
            );
        }
    }

    /// A Wallet whose only key is an ML-DSA key sends no proof to a Credential Issuer that binds to a JWK and does
    /// not list its algorithm.
    #[tokio::test]
    async fn the_wallet_sends_no_jwk_proof_to_an_issuer_that_does_not_list_its_ml_dsa_algorithm() {
        use oid4vc_core::test_utils::KeyStoreSubject;

        let subject = Arc::new(
            KeyStoreSubject::new("did:test:123", "key-1", JwsAlgorithm::MlDsa65)
                .await
                .unwrap(),
        );
        let wallet: Wallet = Wallet::new(subject, vec!["did:test"], vec![JwsAlgorithm::MlDsa65])
            .unwrap()
            .with_http_client(local_http_client());
        let credential_configuration = CredentialConfigurationsSupportedObject {
            cryptographic_binding_methods_supported: vec!["jwk".to_string()],
            proof_types_supported: HashMap::from_iter(vec![(
                ProofType::Jwt,
                KeyProofMetadata {
                    proof_signing_alg_values_supported: ["EdDSA", "ES256", "ML-DSA-44", "ML-DSA-87"]
                        .map(|algorithm| AlgIdentifier::String(algorithm.to_string()))
                        .to_vec(),
                },
            )]),
            ..Default::default()
        };
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/credential"))
            .respond_with(ResponseTemplate::new(400))
            .mount(&mock_server)
            .await;
        let metadata: CredentialIssuerMetadata = serde_json::from_value(serde_json::json!({
            "credential_issuer": "https://credential-issuer.example.com",
            "credential_endpoint": format!("{}/credential", mock_server.uri()),
        }))
        .unwrap();
        let token_response = TokenResponse {
            access_token: "access-token".to_string(),
            token_type: "bearer".to_string(),
            expires_in: None,
            refresh_token: None,
            scope: None,
            authorization_details: None,
        };

        let error = wallet
            .get_credential(
                metadata,
                &token_response,
                None,
                "configuration".to_string(),
                &credential_configuration,
                false,
            )
            .await
            .unwrap_err();

        assert_eq!(error.to_string(), "No matching supported signing algorithms found.");
        assert!(mock_server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn wallet_successfully_retrieves_authorization_server_metadata() {
        // Create a new Wallet.
        let wallet: Wallet = Wallet::new(
            Arc::new(TestSubject::default()),
            vec!["did:test"],
            vec![JwsAlgorithm::EdDSA],
        )
        .unwrap()
        .with_http_client(local_http_client());

        let mock_server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/.well-known/oauth-authorization-server/some/path"))
            .respond_with(ResponseTemplate::new(200).set_body_json(AuthorizationServerMetadata::default()))
            .mount(&mock_server)
            .await;

        // Assert that the Wallet can get the Authorization Server Metadata from the Credential Issuer URL with or without a trailing slash.
        let credential_issuer_url = format!("{}/some/path/", mock_server.uri()).parse().unwrap();
        assert!(
            wallet
                .get_authorization_server_metadata(credential_issuer_url)
                .await
                .is_ok()
        );

        let credential_issuer_url = format!("{}/some/path", mock_server.uri()).parse().unwrap();
        assert!(
            wallet
                .get_authorization_server_metadata(credential_issuer_url)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn wallet_successfully_retrieves_authorization_server_metadata_from_openid_configuration() {
        // Create a new Wallet.
        let wallet: Wallet = Wallet::new(
            Arc::new(TestSubject::default()),
            vec!["did:test"],
            vec![JwsAlgorithm::EdDSA],
        )
        .unwrap()
        .with_http_client(local_http_client());

        let mock_server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/some/path/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_json(AuthorizationServerMetadata::default()))
            .mount(&mock_server)
            .await;

        // Assert that the Wallet can get the Authorization Server Metadata from the Credential Issuer URL with or without a trailing slash.
        let credential_issuer_url = format!("{}/some/path/", mock_server.uri()).parse().unwrap();
        assert!(
            wallet
                .get_authorization_server_metadata(credential_issuer_url)
                .await
                .is_ok()
        );

        let credential_issuer_url = format!("{}/some/path", mock_server.uri()).parse().unwrap();
        assert!(
            wallet
                .get_authorization_server_metadata(credential_issuer_url)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn wallet_successfully_retrieves_credential_issuer_metadata() {
        // Create a new Wallet.
        let wallet: Wallet = Wallet::new(
            Arc::new(TestSubject::default()),
            vec!["did:test"],
            vec![JwsAlgorithm::EdDSA],
        )
        .unwrap()
        .with_http_client(local_http_client());

        let mock_server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/.well-known/openid-credential-issuer/some/path"))
            .respond_with(ResponseTemplate::new(200).set_body_json(CredentialIssuerMetadata::default()))
            .mount(&mock_server)
            .await;

        // Assert that the Wallet can get the Credential Issuer Metadata from the Credential Issuer URL with or without a trailing slash.
        let credential_issuer_url = format!("{}/some/path/", mock_server.uri()).parse().unwrap();
        assert!(
            wallet
                .get_credential_issuer_metadata(credential_issuer_url)
                .await
                .is_ok()
        );

        let credential_issuer_url = format!("{}/some/path", mock_server.uri()).parse().unwrap();
        assert!(
            wallet
                .get_credential_issuer_metadata(credential_issuer_url)
                .await
                .is_ok()
        );
    }
}
