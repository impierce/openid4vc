use anyhow::Result;
use oid4vc_core::{
    Subject, SubjectSyntaxType,
    authorization_request::{AuthorizationRequest, Object},
    authorization_response::AuthorizationResponse,
    jwt::{JwkSet, JwsAlgorithm},
    openid4vc_extension::{Extension, OpenID4VC, ResponseHandle},
};
use reqwest::StatusCode;
use siopv2::{Provider, X509Client, X509Trust};
use std::sync::Arc;

/// Manager struct for [`siopv2::Provider`].
#[derive(Debug)]
pub struct ProviderManager {
    pub provider: Provider,
}

impl ProviderManager {
    pub fn new(
        subject: Arc<dyn Subject>,
        supported_subject_syntax_types: Vec<impl TryInto<SubjectSyntaxType>>,
        supported_signing_algorithms: Vec<JwsAlgorithm>,
    ) -> Result<Self> {
        Ok(Self {
            provider: Provider::new(subject, supported_subject_syntax_types, supported_signing_algorithms)?,
        })
    }

    /// Sends the provider's requests with `client`; see [`Provider::with_http_client`].
    pub fn with_http_client(mut self, client: reqwest::Client) -> Self {
        self.provider = self.provider.with_http_client(client);
        self
    }

    /// Takes a Request Object signed with one of `algorithms`; see [`Provider::with_request_object_algorithms`].
    pub fn with_request_object_algorithms(mut self, algorithms: Vec<JwsAlgorithm>) -> Self {
        self.provider = self.provider.with_request_object_algorithms(algorithms);
        self
    }

    pub async fn validate_request(&self, authorization_request: String) -> Result<AuthorizationRequest<Object>> {
        tracing::debug!("ProviderManager: validating request");
        self.provider.validate_request(authorization_request).await
    }

    /// See [`Provider::validate_request_with_keys`].
    pub async fn validate_request_with_keys<F, Fut>(
        &self,
        authorization_request: String,
        keys_of: F,
    ) -> Result<AuthorizationRequest<Object>>
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = Result<JwkSet>>,
    {
        tracing::debug!("ProviderManager: validating request with keys of its client");
        self.provider
            .validate_request_with_keys(authorization_request, keys_of)
            .await
    }

    /// See [`Provider::validate_request_with_x509`].
    pub async fn validate_request_with_x509(
        &self,
        authorization_request: String,
        trust: &X509Trust,
    ) -> Result<(AuthorizationRequest<Object>, X509Client)> {
        tracing::debug!("ProviderManager: validating request of a client with an X.509 certificate");
        self.provider
            .validate_request_with_x509(authorization_request, trust)
            .await
    }

    pub async fn get_matching_signing_algorithm<E: Extension>(
        &self,
        authorization_request: &AuthorizationRequest<Object<E>>,
    ) -> Result<JwsAlgorithm> {
        self.provider
            .get_matching_signing_algorithm(authorization_request)
            .await
    }

    pub async fn get_matching_subject_syntax_type<E: Extension>(
        &self,
        authorization_request: &AuthorizationRequest<Object<E>>,
    ) -> Result<SubjectSyntaxType> {
        self.provider
            .get_matching_subject_syntax_type(authorization_request)
            .await
    }

    pub async fn generate_response<E: Extension + OpenID4VC>(
        &self,
        authorization_request: &AuthorizationRequest<Object<E>>,
        input: <E::ResponseHandle as ResponseHandle>::Input,
    ) -> Result<AuthorizationResponse<E>> {
        tracing::debug!("ProviderManager: generating response");
        self.provider.generate_response(authorization_request, input).await
    }

    pub async fn send_response<E: Extension>(
        &self,
        authorization_response: &AuthorizationResponse<E>,
    ) -> Result<StatusCode> {
        tracing::debug!("ProviderManager: sending response");
        self.provider.send_response(authorization_response).await
    }

    pub fn default_subject_syntax_types(&self) -> &Vec<SubjectSyntaxType> {
        &self.provider.supported_subject_syntax_types
    }
}
