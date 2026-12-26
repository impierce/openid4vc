//! ISO/IEC 18013-5 mdocs in OpenID4VP ([OpenID4VP 1.0, Appendix
//! B.2](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#appendix-B.2)): the `SessionTranscript` a
//! presentation in the `mso_mdoc` format is bound to when the request is invoked with redirects (Appendix B.2.6.1).
//!
//! The device signature of an mdoc covers more of the request than a key binding JWT does. Next to the `client_id` and
//! the `nonce`, it covers where the response goes and, for an encrypted response, the key it is encrypted to. Both sides
//! describe that with a [`ResponseTarget`]:
//!
//! - the Wallet signs each [`Document`] over [`ResponseTarget::session_transcript`], and puts
//!   [`DeviceResponse::to_base64url`] in the VP Token, one `DeviceResponse` per mdoc;
//! - the Verifier hands the target to
//!   [`VpTokenValidator::validate_vp_token_sent_to`](crate::token::vp_token_validator::VpTokenValidator::validate_vp_token_sent_to).
//!
//! ```
//! # use identity_kit::{jose::Signer, mdoc::{DeviceNameSpaces, DeviceResponse, Document, IssuerSigned}};
//! use oid4vp::mdoc::ResponseTarget;
//!
//! # async fn present(
//! #     mdoc: IssuerSigned, device_key: impl Signer, client_id: &str, nonce: &str, response_uri: &str,
//! # ) -> Result<String, Box<dyn std::error::Error>> {
//! let transcript = ResponseTarget::new(response_uri).session_transcript(client_id, nonce)?;
//! let disclosed = mdoc.select(|_, element| element == "family_name");
//! let document = Document::sign(disclosed, DeviceNameSpaces::new(), &transcript, &device_key).await?;
//! let presentation = DeviceResponse::new(vec![document]).to_base64url();
//! # Ok(presentation)
//! # }
//! ```

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
pub use identity_kit::mdoc::{DeviceNameSpaces, DeviceResponse, Document, IssuerSigned, SessionTranscript};
use identity_kit::mdoc::{DigestAlgorithm, cbor::Value};
use oid4vc_core::jwt::Jwk;

/// The Verifier's encryption key has no thumbprint: it lacks a member of its key type.
#[derive(Debug, thiserror::Error)]
#[error("The key the response is encrypted to has no JWK Thumbprint: {0}")]
pub struct ThumbprintError(#[source] Box<dyn std::error::Error + Send + Sync>);

/// Where a Wallet sends its response, as far as the presentation of an mdoc is bound to it.
///
/// A Verifier builds it from the request it sent, never from the response: a presentation that was made for another
/// target fails because of it.
#[derive(Debug, Clone, PartialEq)]
pub struct ResponseTarget {
    uri: String,
    encryption_key: Option<Jwk>,
}

impl ResponseTarget {
    /// The target of an unencrypted response, `uri` being the `response_uri` or the `redirect_uri` of the request,
    /// whichever it has.
    ///
    /// The Wallet and the Verifier have to use the same characters, so `uri` is the value as it is in the request. A
    /// `Url` may write it otherwise: it adds the `/` to `https://verifier.example`.
    pub fn new(uri: impl Into<String>) -> Self {
        Self {
            uri: uri.into(),
            encryption_key: None,
        }
    }

    /// This target with the response encrypted to `key`, a public key of the Verifier, as with the Response Mode
    /// `direct_post.jwt`. For the Wallet it is
    /// [`ResponseEncryption::key`](crate::encryption::ResponseEncryption::key).
    pub fn with_encryption_key(mut self, key: Jwk) -> Self {
        self.encryption_key = Some(key);
        self
    }

    /// The `SessionTranscript` of a presentation sent here, with the `OpenID4VPHandover` of a request with `client_id`,
    /// its Client Identifier Prefix included, and `nonce`.
    pub fn session_transcript(&self, client_id: &str, nonce: &str) -> Result<SessionTranscript, ThumbprintError> {
        let thumbprint = match &self.encryption_key {
            Some(key) => Value::Bytes(thumbprint(key)?),
            None => Value::Null,
        };
        let handover_info = Value::from(vec![
            Value::from(client_id),
            Value::from(nonce),
            thumbprint,
            Value::from(self.uri.as_str()),
        ]);
        let digest = DigestAlgorithm::Sha256.digest(&handover_info.to_vec());
        Ok(SessionTranscript::with_handover(Value::from(vec![
            Value::from("OpenID4VPHandover"),
            Value::Bytes(digest),
        ])))
    }
}

/// The JWK SHA-256 Thumbprint of `key` (RFC 7638).
fn thumbprint(key: &Jwk) -> Result<Vec<u8>, ThumbprintError> {
    let encoded = key
        .thumbprint_sha256()
        .map_err(|error| ThumbprintError(Box::new(error)))?;
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|error| ThumbprintError(Box::new(error)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CLIENT_ID: &str = "x509_san_dns:example.com";
    const NONCE: &str = "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA";

    /// The example key of OpenID4VP 1.0, Appendix B.2.6.1.
    fn encryption_key() -> Jwk {
        serde_json::from_value(json!({
            "kty": "EC",
            "crv": "P-256",
            "x": "DxiH5Q4Yx3UrukE2lWCErq8N8bqC9CHLLrAwLz5BmE0",
            "y": "XtLM4-3h5o3HUH0MHVJV0kyq0iBlrBwlh8qEDMZ4-Pc",
            "use": "enc",
            "alg": "ECDH-ES",
            "kid": "1"
        }))
        .unwrap()
    }

    fn hex(data: &[u8]) -> String {
        data.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// The `SessionTranscript` of the example in OpenID4VP 1.0, Appendix B.2.6.1.
    #[test]
    fn session_transcript_is_the_one_of_the_specification() {
        let transcript = ResponseTarget::new("https://example.com/response")
            .with_encryption_key(encryption_key())
            .session_transcript(CLIENT_ID, NONCE)
            .unwrap();
        assert_eq!(
            hex(&transcript.to_cbor()),
            "83f6f682714f70656e494434565048616e646f7665725820048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac"
        );
    }

    #[test]
    fn every_parameter_changes_the_session_transcript() {
        let target = ResponseTarget::new("https://example.com/response");
        let transcripts = [
            target.session_transcript(CLIENT_ID, NONCE),
            target.session_transcript("example.com", NONCE),
            target.session_transcript(CLIENT_ID, "nonce"),
            ResponseTarget::new("https://example.com/other").session_transcript(CLIENT_ID, NONCE),
            target
                .clone()
                .with_encryption_key(encryption_key())
                .session_transcript(CLIENT_ID, NONCE),
        ]
        .map(|transcript| transcript.unwrap().to_cbor());
        for (index, transcript) in transcripts.iter().enumerate() {
            assert!(!transcripts[..index].contains(transcript), "{index}");
        }
    }

    #[test]
    fn a_key_without_a_thumbprint_is_an_error() {
        let key: Jwk = serde_json::from_value(json!({ "kty": "EC", "crv": "P-256" })).unwrap();
        assert!(
            ResponseTarget::new("https://example.com/response")
                .with_encryption_key(key)
                .session_transcript(CLIENT_ID, NONCE)
                .is_err()
        );
    }
}
