use crate::storage::Storage;
use anyhow::Result;
use oid4vc_core::{
    Subject,
    jwt::{JWK_ALGORITHMS, JwsAlgorithm},
};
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
                    credential_configurations_supported: advertised_configurations(
                        storage.get_credential_configurations_supported(),
                        &proof_signing_algorithms,
                    ),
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
    /// algorithm from the metadata picks one its proof is accepted with. A configuration that binds to a JWK only
    /// lists the ones of [`JWK_ALGORITHMS`] among them. A configuration left with none is in neither the metadata nor
    /// the Credential Offers, and is back once the algorithms set here include one of its own.
    ///
    /// What was changed in the Credential Configurations of the metadata before is lost: set the algorithms first.
    pub fn with_proof_signing_algorithms(mut self, proof_signing_algorithms: Vec<JwsAlgorithm>) -> Self {
        self.credential_issuer.metadata.credential_configurations_supported = advertised_configurations(
            self.storage.get_credential_configurations_supported(),
            &proof_signing_algorithms,
        );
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

/// The Credential Configurations of a storage as the metadata lists them.
///
/// For `jwt` key proofs, each lists the algorithms of its `proof_signing_alg_values_supported` that a key proof for it
/// is accepted in, in the order the configuration has them: the ones the Credential Issuer takes key proofs in and,
/// for a configuration that binds to a key only (`jwk`, `cose_key`), that are among [`JWK_ALGORITHMS`], as a key proof for it names its
/// key by `jwk`. An entry that is no algorithm name is left out.
///
/// A configuration left with no algorithm is not listed: `proof_signing_alg_values_supported` is "a non-empty array"
/// (OpenID4VCI 1.0, Section 12.2.4), and no key proof for the configuration would be accepted. A configuration
/// without `jwt` key proofs stays as it is.
fn advertised_configurations(
    mut configurations: HashMap<String, CredentialConfigurationsSupportedObject>,
    proof_signing_algorithms: &[JwsAlgorithm],
) -> HashMap<String, CredentialConfigurationsSupportedObject> {
    configurations.retain(|credential_configuration_id, configuration| {
        let binding_methods = &configuration.cryptographic_binding_methods_supported;
        let binds_to_a_key_only = !binding_methods.is_empty()
            && binding_methods
                .iter()
                .all(|method| matches!(method.as_str(), "jwk" | "cose_key"));
        let Some(key_proof_metadata) = configuration.proof_types_supported.get_mut(&ProofType::Jwt) else {
            return true;
        };
        let listed_algorithms = &mut key_proof_metadata.proof_signing_alg_values_supported;
        listed_algorithms.retain(|listed| {
            proof_signing_algorithms.iter().any(|algorithm| {
                matches!(listed, AlgIdentifier::String(name) if algorithm.as_str() == name)
                    && (!binds_to_a_key_only || JWK_ALGORITHMS.contains(algorithm))
            })
        });
        if listed_algorithms.is_empty() {
            tracing::debug!(
                %credential_configuration_id,
                "Credential Configuration left out of the metadata: no key proof algorithm in common"
            );
        }
        !listed_algorithms.is_empty()
    });
    configurations
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn configuration(
        binding_methods: &[&str],
        proof_types_supported: Value,
    ) -> CredentialConfigurationsSupportedObject {
        serde_json::from_value(json!({
            "format": "jwt_vc_json",
            "cryptographic_binding_methods_supported": binding_methods,
            "credential_definition": { "type": ["VerifiableCredential"] },
            "proof_types_supported": proof_types_supported,
        }))
        .unwrap()
    }

    fn jwt_proofs(algorithms: &[&str]) -> Value {
        json!({ "jwt": { "proof_signing_alg_values_supported": algorithms } })
    }

    /// The algorithms listed for `jwt` key proofs by the configurations that are advertised, by their id.
    fn advertised(
        configurations: &[(&str, CredentialConfigurationsSupportedObject)],
        proof_signing_algorithms: &[JwsAlgorithm],
    ) -> Vec<(String, Vec<String>)> {
        let configurations = configurations
            .iter()
            .map(|(id, configuration)| (id.to_string(), configuration.clone()))
            .collect();
        let mut advertised: Vec<_> = advertised_configurations(configurations, proof_signing_algorithms)
            .into_iter()
            .map(|(id, configuration)| {
                let listed = configuration.proof_types_supported[&ProofType::Jwt]
                    .proof_signing_alg_values_supported
                    .iter()
                    .map(|listed| serde_json::to_value(listed).unwrap().as_str().unwrap().to_string())
                    .collect();
                (id, listed)
            })
            .collect();
        advertised.sort();
        advertised
    }

    fn listed(id: &str, algorithms: &[&str]) -> (String, Vec<String>) {
        (id.to_string(), algorithms.iter().map(|name| name.to_string()).collect())
    }

    #[test]
    fn a_configuration_left_with_no_proof_algorithm_is_not_advertised() {
        let configurations = [
            ("es256", configuration(&["did:key"], jwt_proofs(&["ES256"]))),
            ("both", configuration(&["did:key"], jwt_proofs(&["EdDSA", "ES256"]))),
            // One that lists none, or no algorithm name, to begin with.
            ("none", configuration(&["did:key"], jwt_proofs(&[]))),
            ("unknown", configuration(&["did:key"], jwt_proofs(&["FUTURE"]))),
        ];

        assert_eq!(
            advertised(&configurations, &[JwsAlgorithm::EdDSA]),
            [listed("both", &["EdDSA"])]
        );
        assert_eq!(
            advertised(&configurations, &[JwsAlgorithm::ES256, JwsAlgorithm::EdDSA]),
            [listed("both", &["EdDSA", "ES256"]), listed("es256", &["ES256"])]
        );
        assert_eq!(advertised(&configurations, &[JwsAlgorithm::MlDsa65]), []);
        assert_eq!(advertised(&configurations, &[]), []);
    }

    #[test]
    fn a_configuration_without_jwt_key_proofs_is_advertised_as_it_is() {
        let without_binding: CredentialConfigurationsSupportedObject = serde_json::from_value(json!({
            "format": "jwt_vc_json",
            "credential_definition": { "type": ["VerifiableCredential"] },
        }))
        .unwrap();
        let configurations: HashMap<_, _> = [("without_binding".to_string(), without_binding)].into();

        assert_eq!(advertised_configurations(configurations.clone(), &[]), configurations);
    }

    #[test]
    fn a_configuration_that_binds_to_a_key_only_lists_the_algorithms_a_jwk_proof_is_taken_in() {
        let algorithms = ["ML-DSA-65", "ES256K", "ES256", "EdDSA"];
        let configurations = [
            ("jwk", configuration(&["jwk"], jwt_proofs(&algorithms))),
            ("cose_key", configuration(&["cose_key"], jwt_proofs(&algorithms))),
            (
                "jwk_and_did",
                configuration(&["jwk", "did:key"], jwt_proofs(&algorithms)),
            ),
            ("did", configuration(&["did:key"], jwt_proofs(&algorithms))),
        ];
        let taken = [
            JwsAlgorithm::EdDSA,
            JwsAlgorithm::ES256,
            JwsAlgorithm::ES256K,
            JwsAlgorithm::MlDsa65,
        ];
        let by_jwk: Vec<&str> = algorithms
            .into_iter()
            .filter(|name| JWK_ALGORITHMS.iter().any(|algorithm| algorithm.as_str() == *name))
            .collect();
        assert!(by_jwk.contains(&"ES256") && !by_jwk.contains(&"ES256K"));

        assert_eq!(
            advertised(&configurations, &taken),
            [
                listed("cose_key", &by_jwk),
                listed("did", &algorithms),
                listed("jwk", &by_jwk),
                listed("jwk_and_did", &algorithms)
            ]
        );
        // Left with none, it is not advertised.
        assert_eq!(
            advertised(&configurations, &[JwsAlgorithm::ES256K]),
            [listed("did", &["ES256K"]), listed("jwk_and_did", &["ES256K"])]
        );
    }
}
