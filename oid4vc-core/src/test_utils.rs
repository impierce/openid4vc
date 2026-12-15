use std::sync::Arc;

use crate::{Sign, Subject, Verify, authentication::sign::ExternalSign};
use anyhow::Result;
use async_trait::async_trait;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey};
use identity_kit::{
    jose::{Jwk, JwsAlgorithm, KeyType, Signer as _},
    keys::{InMemoryKeyStore, KeySigner, KeySpec, KeyStore},
};
use std::sync::LazyLock;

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

/// A subject with a key of its own in an identity-kit [`InMemoryKeyStore`], for any algorithm the store signs with:
/// EdDSA, ES256 and ML-DSA-44, -65 and -87 among them. Its key is the one its `kid` names, whatever the DID: `did:key`
/// and `did:jwk` hold no ML-DSA key. It resolves its own key and the keys it is told of ([`Self::knowing`]), as a
/// subject with a DID resolver resolves the keys of others.
pub struct KeyStoreSubject {
    pub did: identity_kit::did::Did,
    pub key_id: String,
    signer: KeySigner<InMemoryKeyStore>,
    known_keys: std::collections::HashMap<String, Jwk>,
}

impl std::fmt::Debug for KeyStoreSubject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyStoreSubject")
            .field("did", &self.did)
            .field("key_id", &self.key_id)
            .field("algorithm", &self.signer.alg())
            .finish_non_exhaustive()
    }
}

impl KeyStoreSubject {
    /// A subject `did` with a new key for `algorithm`, named `<did>#<key_id>`.
    pub async fn new(did: &str, key_id: &str, algorithm: JwsAlgorithm) -> Result<Self> {
        let key_type =
            KeyType::for_algorithm(algorithm).ok_or_else(|| anyhow::anyhow!("No key type signs with {algorithm}"))?;
        let store = InMemoryKeyStore::new();
        let key = store.generate(KeySpec::new(key_type, algorithm)).await?;
        Ok(KeyStoreSubject {
            did: identity_kit::did::Did::parse(did)?,
            key_id: format!("{did}#{key_id}"),
            signer: KeySigner::new(store, key, algorithm).await?,
            known_keys: Default::default(),
        })
    }

    /// This subject, resolving the key of `other` too.
    pub fn knowing(mut self, other: &KeyStoreSubject) -> Self {
        self.known_keys.insert(other.key_id.clone(), other.public_jwk().clone());
        self
    }

    /// A JWT with `header` and `claims` as given, signed with the subject's key under the algorithm of that key,
    /// whatever `alg` the header names: for a signature presented under another algorithm than the one that made it.
    pub async fn sign_as_is(&self, header: &serde_json::Value, claims: &serde_json::Value) -> Result<String> {
        let message = [
            crate::jwt::base64_url_encode(header)?,
            crate::jwt::base64_url_encode(claims)?,
        ]
        .join(".");
        let signature = self.signer.sign(message.as_bytes()).await?;
        Ok([
            message,
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature),
        ]
        .join("."))
    }

    /// The algorithm of the subject's key.
    pub fn algorithm(&self) -> JwsAlgorithm {
        self.signer.alg()
    }

    /// The subject's public key.
    pub fn public_jwk(&self) -> &Jwk {
        self.signer.public_jwk()
    }
}

#[async_trait]
impl Sign for KeyStoreSubject {
    async fn key_id(&self, _subject_syntax_type: &str, _algorithm: JwsAlgorithm) -> Option<String> {
        Some(self.key_id.clone())
    }

    /// Signs with the subject's key and its algorithm; another `algorithm` is an error.
    async fn sign(&self, message: &str, _subject_syntax_type: &str, algorithm: JwsAlgorithm) -> Result<Vec<u8>> {
        anyhow::ensure!(
            algorithm == self.signer.alg(),
            "The key of the subject signs with {}, not with {algorithm}",
            self.signer.alg()
        );
        Ok(self.signer.sign(message.as_bytes()).await?)
    }

    fn external_signer(&self) -> Option<Arc<dyn ExternalSign>> {
        None
    }
}

#[async_trait]
impl Verify for KeyStoreSubject {
    async fn public_key(&self, kid: &str) -> Result<Jwk> {
        if kid == self.key_id {
            return Ok(self.signer.public_jwk().clone());
        }
        self.known_keys
            .get(kid)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("The subject knows no key {kid}"))
    }
}

#[async_trait]
impl Subject for KeyStoreSubject {
    async fn identifier(&self, _subject_syntax_type: &str, _algorithm: JwsAlgorithm) -> Result<String> {
        Ok(self.did.to_string())
    }
}
