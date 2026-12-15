use crate::{Subject, Verify, jwt};
use anyhow::Result;
use identity_kit::jose::{Jwk, JwsVerifier};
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

    pub async fn decode<T: DeserializeOwned>(&self, jwt: String) -> Result<T> {
        let (kid, algorithm) = jwt::extract_header(&jwt)?;

        let public_key = self.public_key(&kid).await?;
        jwt::decode(&jwt, &public_key, algorithm, self.jws_verifier())
    }
}
