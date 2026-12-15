use crate::storage::Storage;
use anyhow::Result;
use oid4vc_core::{Subject, jwt::JwsAlgorithm};
use oid4vci::credential_offer::CredentialConfigurationIds;
use oid4vci::{
    credential_issuer::{
        CredentialIssuer, authorization_server_metadata::AuthorizationServerMetadata,
        credential_issuer_metadata::CredentialIssuerMetadata,
    },
    credential_offer::{CredentialOffer, CredentialOfferParameters, Grants},
};
use reqwest::Url;
use std::{net::TcpListener, sync::Arc};

#[derive(Clone)]
pub struct CredentialIssuerManager<S: Storage> {
    pub credential_issuer: CredentialIssuer,
    pub subject: Arc<dyn Subject>,
    pub storage: S,
    pub listener: Arc<TcpListener>,
    /// The algorithms this Credential Issuer takes key proofs in: `EdDSA` and `ES256` unless set otherwise. A proof
    /// signed with another is refused, whatever the Credential Configuration lists and whatever the subject could
    /// verify. A Credential Configuration narrows these with its `proof_signing_alg_values_supported`.
    pub proof_signing_algorithms: Vec<JwsAlgorithm>,
}

impl<S: Storage> CredentialIssuerManager<S> {
    pub fn new(listener: Option<TcpListener>, storage: S, subject: Arc<dyn Subject>) -> Result<Self> {
        // `TcpListener::bind("127.0.0.1:0")` will bind to a random port.
        let listener = listener.unwrap_or_else(|| TcpListener::bind("127.0.0.1:0").unwrap());
        let issuer_url: Url = format!("http://{:?}", listener.local_addr()?).parse()?;
        Ok(Self {
            credential_issuer: CredentialIssuer {
                subject: subject.clone(),
                metadata: CredentialIssuerMetadata {
                    credential_issuer: issuer_url.clone().into(),
                    authorization_servers: vec![],
                    nonce_endpoint: None,
                    credential_endpoint: issuer_url.join("/credential")?,
                    deferred_credential_endpoint: None,
                    notification_endpoint: Some(issuer_url.join("/notification")?),
                    credential_response_encryption: None,
                    credential_identifiers_supported: None,
                    batch_credential_issuance: None,
                    signed_metadata: None,
                    display: None,
                    credential_configurations_supported: storage.get_credential_configurations_supported(),
                },
                authorization_server_metadata: AuthorizationServerMetadata {
                    issuer: issuer_url.clone(),
                    pushed_authorization_request_endpoint: Some(issuer_url.join("/par")?),
                    authorization_endpoint: Some(issuer_url.join("/authorize")?),
                    token_endpoint: Some(issuer_url.join("/token")?),
                    pre_authorized_grant_anonymous_access_supported: Some(true),
                    ..Default::default()
                },
            },
            subject,
            storage,
            listener: Arc::new(listener),
            proof_signing_algorithms: vec![JwsAlgorithm::EdDSA, JwsAlgorithm::ES256],
        })
    }

    /// Sets the algorithms this Credential Issuer takes key proofs in, in place of `EdDSA` and `ES256`.
    pub fn with_proof_signing_algorithms(mut self, proof_signing_algorithms: Vec<JwsAlgorithm>) -> Self {
        self.proof_signing_algorithms = proof_signing_algorithms;
        self
    }

    pub fn credential_issuer_url(&self) -> Result<Url> {
        Ok(self.credential_issuer.metadata.credential_issuer.url())
    }

    pub fn credential_offer(&self) -> Result<CredentialOfferParameters> {
        let credential_configuration_ids: Vec<String> = self
            .credential_issuer
            .metadata
            .credential_configurations_supported
            .iter()
            .map(|credential| credential.0.clone())
            .collect();
        Ok(CredentialOfferParameters {
            credential_issuer: self.credential_issuer.metadata.credential_issuer.clone(),
            credential_configuration_ids: CredentialConfigurationIds::try_new(credential_configuration_ids)?,
            grants: Some(Grants {
                authorization_code: self.storage.get_authorization_code(),
                pre_authorized_code: self.storage.get_pre_authorized_code(),
            }),
        })
    }

    pub fn credential_offer_uri(&self) -> Result<Url> {
        let issuer_url = self.credential_issuer.metadata.credential_issuer.url();
        Ok(issuer_url.join("/credential_offer")?)
    }

    pub fn credential_offer_query(&self, by_reference: bool) -> Result<String> {
        if by_reference {
            Ok(CredentialOffer::CredentialOfferUri(self.credential_offer_uri()?).to_string())
        } else {
            Ok(CredentialOffer::CredentialOffer(Box::new(self.credential_offer()?)).to_string())
        }
    }
}
