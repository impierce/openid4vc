use anyhow::Result;
use async_trait::async_trait;
use identity_kit::jose::{DefaultVerifier, Jwk, JwsVerifier};

/// This [`Verify`] trait is used to verify JWTs.
#[async_trait]
pub trait Verify: Send + Sync {
    /// The public key `kid` names, as a JWK: an `OKP` key for `EdDSA`, an `EC` key for `ES256`, an `AKP` key with its
    /// `alg` for ML-DSA (RFC 9964). [`jwt::public_jwk`](crate::jwt::public_jwk) makes one from the bytes of an
    /// Ed25519, a P-256 or an ML-DSA key.
    async fn public_key(&self, kid: &str) -> Result<Jwk>;

    /// What verifies a signature with a key of [`public_key`](Self::public_key): identity-kit's [`DefaultVerifier`]
    /// unless an implementation returns another, for an algorithm that one does not verify or to verify elsewhere.
    ///
    /// A type that wraps another `Verify` has to implement this method and forward it. Left to the default, the
    /// wrapper verifies with [`DefaultVerifier`] whatever the wrapped type verifies with.
    fn jws_verifier(&self) -> &dyn JwsVerifier {
        &DefaultVerifier
    }
}
