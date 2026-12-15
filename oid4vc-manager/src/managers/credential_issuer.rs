use crate::storage::Storage;
use anyhow::Result;
use oid4vc_core::{Subject, jwt::JwsAlgorithm};
use oid4vci::credential_offer::CredentialConfigurationIds;
use oid4vci::{
    credential_issuer::{
        CredentialIssuer,
        authorization_server_metadata::AuthorizationServerMetadata,
        credential_configurations_supported::{AlgIdentifier, CredentialConfigurationsSupportedObject},
        credential_issuer_metadata::CredentialIssuerMetadata,
    },
    credential_offer::{CredentialOffer, CredentialOfferParameters, Grants},
    proof::ProofType,
};
use reqwest::Url;
use std::{collections::HashMap, net::TcpListener, sync::Arc};

#[derive(Clone)]
pub struct CredentialIssuerManager<S: Storage> {
    pub credential_issuer: CredentialIssuer,
    pub subject: Arc<dyn Subject>,
    pub storage: S,
    pub listener: Arc<TcpListener>,
    /// The algorithms this Credential Issuer takes key proofs in: `EdDSA` and `ES256` unless set otherwise. A proof
    /// signed with another is refused, whatever the Credential Configuration lists and whatever the subject could
    /// verify. A Credential Configuration narrows these with its `proof_signing_alg_values_supported`.
    ///
    /// Set them with [`Self::with_proof_signing_algorithms`], which also keeps the metadata in step: assigning the
    /// field leaves the metadata listing what it listed.
    pub proof_signing_algorithms: Vec<JwsAlgorithm>,
}

impl<S: Storage> CredentialIssuerManager<S> {
    pub fn new(listener: Option<TcpListener>, storage: S, subject: Arc<dyn Subject>) -> Result<Self> {
        // `TcpListener::bind("127.0.0.1:0")` will bind to a random port.
        let listener = listener.unwrap_or_else(|| TcpListener::bind("127.0.0.1:0").unwrap());
        let issuer_url: Url = format!("http://{:?}", listener.local_addr()?).parse()?;
        let proof_signing_algorithms = vec![JwsAlgorithm::EdDSA, JwsAlgorithm::ES256];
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
                    credential_configurations_supported: advertised_configurations(&storage, &proof_signing_algorithms),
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
            proof_signing_algorithms,
        })
    }

    /// Sets the algorithms this Credential Issuer takes key proofs in, in place of `EdDSA` and `ES256`.
    ///
    /// The Credential Configurations of the metadata are read from the storage again and list, for `jwt` key proofs,
    /// the algorithms of their `proof_signing_alg_values_supported` that are among these: a Wallet that picks an
    /// algorithm from the metadata picks one its proof is accepted with.
    pub fn with_proof_signing_algorithms(mut self, proof_signing_algorithms: Vec<JwsAlgorithm>) -> Self {
        self.credential_issuer.metadata.credential_configurations_supported =
            advertised_configurations(&self.storage, &proof_signing_algorithms);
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

/// The Credential Configurations of `storage` as the metadata lists them: for `jwt` key proofs, each lists the
/// algorithms of its `proof_signing_alg_values_supported` that the Credential Issuer takes key proofs in, in the
/// order the configuration has them. An entry that is no algorithm name is left out, and with none in common the
/// list is empty: no Wallet finds an algorithm to sign with. A configuration without `jwt` key proofs stays as it is.
fn advertised_configurations<S: Storage>(
    storage: &S,
    proof_signing_algorithms: &[JwsAlgorithm],
) -> HashMap<String, CredentialConfigurationsSupportedObject> {
    let mut configurations = storage.get_credential_configurations_supported();
    for configuration in configurations.values_mut() {
        if let Some(key_proof_metadata) = configuration.proof_types_supported.get_mut(&ProofType::Jwt) {
            key_proof_metadata.proof_signing_alg_values_supported.retain(|listed| {
                matches!(listed, AlgIdentifier::String(name)
                    if proof_signing_algorithms.iter().any(|algorithm| algorithm.as_str() == name))
            });
        }
    }
    configurations
}
