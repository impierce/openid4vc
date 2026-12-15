// Move this to the mock repo.
pub mod memory_storage;

use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey};
use identity_kit::jose::{Jwk, JwsAlgorithm};
use oid4vc_core::{Sign, Subject, Verify, authentication::sign::ExternalSign};
use siopv2::{StandardClaimsRequests, StandardClaimsValues};
use std::sync::LazyLock;

/// A client for the servers of these tests, which run on 127.0.0.1 over plain `http`: the default client
/// (`oid4vc_core::http_client`) refuses both.
pub fn local_http_client() -> reqwest::Client {
    // Installs the `ring` provider that `reqwest::Client::new` needs.
    let _ = oid4vc_core::http_client();
    reqwest::Client::new()
}

// SigningKey for mocking purposes.
pub static TEST_KEYPAIR: LazyLock<SigningKey> = LazyLock::new(|| SigningKey::generate(&mut rand::rng()));

#[derive(Debug)]
pub struct TestSubject {
    pub did: identity_kit::did::Did,
    pub key_id: String,
}

impl Default for TestSubject {
    fn default() -> Self {
        TestSubject {
            did: identity_kit::did::Did::parse("did:test:123").unwrap(),
            key_id: String::default(),
        }
    }
}

impl TestSubject {
    pub fn new(did: String, key_id: String) -> Result<Self> {
        Ok(TestSubject {
            did: identity_kit::did::Did::parse(&did)?,
            key_id,
        })
    }
}

#[async_trait]
impl Sign for TestSubject {
    async fn key_id(&self, _subject_syntax_type: &str, _algorithm: JwsAlgorithm) -> Option<String> {
        Some(self.key_id.clone())
    }

    async fn sign(&self, message: &str, _subject_syntax_type: &str, _algorithm: JwsAlgorithm) -> Result<Vec<u8>> {
        let signature: Signature = TEST_KEYPAIR.sign(message.as_bytes());
        Ok(signature.to_bytes().to_vec())
    }

    fn external_signer(&self) -> Option<Arc<dyn ExternalSign>> {
        None
    }
}

#[async_trait]
impl Verify for TestSubject {
    async fn public_key(&self, _kid: &str) -> Result<Jwk> {
        Ok(Jwk::from_ed25519_public(TEST_KEYPAIR.verifying_key().as_bytes())?)
    }
}

#[async_trait]
impl Subject for TestSubject {
    async fn identifier(&self, _subject_syntax_type: &str, _algorithm: JwsAlgorithm) -> Result<String> {
        Ok(self.did.to_string())
    }
}

#[derive(Default)]
pub struct MockVerifier;

impl MockVerifier {
    pub fn new() -> Self {
        MockVerifier {}
    }
}

#[async_trait]
impl Verify for MockVerifier {
    async fn public_key(&self, _kid: &str) -> Result<Jwk> {
        Ok(Jwk::from_ed25519_public(TEST_KEYPAIR.verifying_key().as_bytes())?)
    }
}

pub trait Storage {
    fn fetch_claims(&self, request_claims: &StandardClaimsRequests) -> StandardClaimsValues;
}

#[derive(Default, Debug)]
pub struct MemoryStorage {
    data: StandardClaimsValues,
}

impl MemoryStorage {
    pub fn new(data: StandardClaimsValues) -> Self {
        MemoryStorage { data }
    }
}

impl Storage for MemoryStorage {
    fn fetch_claims(&self, request_claims: &StandardClaimsRequests) -> StandardClaimsValues {
        let mut present = StandardClaimsValues::default();

        macro_rules! present_if {
            ($claim:ident) => {
                if request_claims.$claim.is_some() {
                    present.$claim = self.data.$claim.clone();
                }
            };
        }

        present_if!(name);
        present_if!(family_name);
        present_if!(given_name);
        present_if!(middle_name);
        present_if!(nickname);
        present_if!(preferred_username);
        present_if!(profile);
        present_if!(picture);
        present_if!(website);
        present_if!(gender);
        present_if!(birthdate);
        present_if!(zoneinfo);
        present_if!(locale);
        present_if!(updated_at);
        present_if!(email);
        present_if!(email_verified);
        present_if!(address);
        present_if!(phone_number);
        present_if!(phone_number_verified);

        present
    }
}

// Get the claims from a JWT without performing validation.
pub fn get_jwt_claims(jwt: &serde_json::Value) -> serde_json::Value {
    oid4vc_core::utils::jwt::get_unverified_jwt_claims(jwt).unwrap()
}
