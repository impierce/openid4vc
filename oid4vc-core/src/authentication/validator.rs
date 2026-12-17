use crate::{Subject, Verify, jwt};
use anyhow::Result;
use identity_kit::jose::{Jwk, JwsAlgorithm, JwsVerifier};
use serde::de::DeserializeOwned;
use std::sync::Arc;

pub enum Validator {
    Subject(Arc<dyn Subject>),
    Verifier(Arc<dyn Verify>),
}

impl Validator {
    pub async fn public_key(&self, kid: &str) -> Result<Jwk> {
        match self {
            Validator::Subject(subject) => subject.public_key(kid).await,
            Validator::Verifier(verifier) => verifier.public_key(kid).await,
        }
    }

    /// The [`JwsVerifier`] of the subject or verifier: see [`Verify::jws_verifier`].
    pub fn jws_verifier(&self) -> &dyn JwsVerifier {
        match self {
            Validator::Subject(subject) => subject.jws_verifier(),
            Validator::Verifier(verifier) => verifier.jws_verifier(),
        }
    }

    /// Verifies `jwt` with the key its `kid` names and returns its claims. The JWT has to be signed with one of
    /// `accepted_algorithms`, the algorithms the caller listed, asked for or is configured with: a JWT signed with
    /// another is refused before its key is looked up. See [`jwt::decode`].
    pub async fn decode<T: DeserializeOwned>(&self, jwt: String, accepted_algorithms: &[JwsAlgorithm]) -> Result<T> {
        let header = jwt::decode_header(&jwt)?;
        header.algorithm_among(accepted_algorithms)?;
        let kid = header
            .kid()
            .ok_or_else(|| anyhow::anyhow!("No key identifier found in the header."))?;

        let public_key = self.public_key(kid).await?;
        jwt::decode(&jwt, &public_key, accepted_algorithms, self.jws_verifier())
    }
}
