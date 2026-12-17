use std::collections::HashMap;

use oid4vc_core::authentication::subject::SigningSubject;
use oid4vci::{
    authorization_response::AuthorizationResponse,
    credential_issuer::{ProofKey, credential_configurations_supported::CredentialConfigurationsSupportedObject},
    credential_offer::{AuthorizationCode, PreAuthorizedCode},
    credential_response::CredentialResponse,
    token_request::TokenRequest,
    token_response::TokenResponse,
    wallet::PushedAuthorizationResponse,
};
use reqwest::Url;

// Represents the Credential Issuer's server logic.
pub trait Storage: Send + Sync {
    fn get_credential_configurations_supported(&self) -> HashMap<String, CredentialConfigurationsSupportedObject>;
    fn get_pushed_authorization_response(&self) -> Option<PushedAuthorizationResponse>;
    fn get_authorization_response(&self) -> Option<AuthorizationResponse>;
    fn get_authorization_code(&self) -> Option<AuthorizationCode>;
    fn get_pre_authorized_code(&self) -> Option<PreAuthorizedCode>;
    fn get_token_response(&self, token_request: TokenRequest) -> Option<TokenResponse>;
    /// The Credential Response for a Credential Request whose key proof validated.
    ///
    /// `proof_key` is the key that proof was verified with: bind the credential to it (OpenID4VCI 1.0, Section 8.1).
    /// For [`ProofKey::Kid`] it is the DID URL of a key in the Wallet's DID Document; for [`ProofKey::Jwk`] it is the
    /// key itself, which no identifier names. How the credential expresses the binding is up to its format.
    fn get_credential_response(
        &self,
        access_token: String,
        credential_configuration_id: String,
        proof_key: ProofKey,
        issuer_did: Url,
        subject: SigningSubject,
    ) -> Option<CredentialResponse>;
    fn get_state(&self) -> Option<String>;
    fn set_state(&mut self, state: String);
}
