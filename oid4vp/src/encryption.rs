//! Encrypted Authorization Responses ([OpenID4VP 1.0, Section
//! 8.3](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-8.3)), as the Response Mode
//! `direct_post.jwt` (Section 8.3.1) sends them: a JWE whose payload is the JSON object of the response parameters.
//!
//! The algorithms are those the OpenID4VC High Assurance Interoperability Profile 1.0, Section 5 requires: `ECDH-ES`
//! with a P-256 key, and `A128GCM` or `A256GCM`.
//!
//! The Wallet needs nothing of this module to respond: `Provider::generate_response` encrypts a response when the
//! request asks for it. A Verifier generates an [`EcdhKey`] for each request, puts its public key, with a `kid`, in the
//! `jwks` of its client metadata, and decrypts what it receives with [`EncryptedResponse::decrypt`].

use crate::authorization_request::ClientMetadataParameters;
use crate::oid4vp::{AuthorizationResponseParameters, OID4VP};
use crate::token::vp_token::VpToken;
use identity_kit::jose::{CompactJwe, JweAlgorithm, JweHeader};
pub use identity_kit::jose::{EcdhKey, JweDecrypter, JweEncryption, JweError};
use oid4vc_core::authorization_response::AuthorizationResponse;
use oid4vc_core::jwt::Jwk;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// The Response Mode of an encrypted response sent to the `response_uri` (OpenID4VP 1.0, Section 8.3.1).
pub const DIRECT_POST_JWT: &str = "direct_post.jwt";

/// The content encryption algorithms the Wallet encrypts with, the preferred one first: "If both are supported, the
/// Wallet SHOULD use A256GCM for the JWE enc" (HAIP 1.0, Section 5).
const PREFERRED_ENC: [JweEncryption; 2] = [JweEncryption::A256Gcm, JweEncryption::A128Gcm];

/// Why a response is not encrypted, or an encrypted one not read.
///
/// A Wallet that cannot encrypt sends no presentation: "it MAY send an error response without encryption" (OpenID4VP
/// 1.0, Section 8.3.1).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ResponseEncryptionError {
    #[error("The response mode `{0}` is not supported.")]
    UnsupportedResponseMode(String),
    #[error("The client metadata has no `jwks` to encrypt the response to.")]
    MissingKeys,
    #[error("The `jwks` of the client metadata has no P-256 encryption key with the `alg` `ECDH-ES`.")]
    NoSupportedKey,
    #[error("`encrypted_response_enc_values_supported` has neither `A128GCM` nor `A256GCM`.")]
    NoSupportedEncryption,
    #[error("The response is already encrypted.")]
    AlreadyEncrypted,
    /// The payload is left out of the error: it holds the presentations.
    #[error("The payload of the encrypted response is not an authorization response.")]
    InvalidPayload,
    #[error(transparent)]
    Jwe(#[from] JweError),
}

/// How the Wallet encrypts a response: to which key of the Verifier, with which content encryption algorithm.
#[derive(Debug, Clone, PartialEq)]
pub struct ResponseEncryption {
    key: Jwk,
    enc: JweEncryption,
}

impl ResponseEncryption {
    /// Chooses from what the Verifier lists in its client metadata: the first key of `jwks` the Wallet can encrypt to,
    /// and `A256GCM` when `encrypted_response_enc_values_supported` has it, or else `A128GCM`. A Verifier that sends no
    /// such list gets the default, `A128GCM`; a list with neither is an error.
    ///
    /// An error means that the Wallet cannot respond to a request with an encrypted response mode, which it can find
    /// out before it asks the user.
    pub fn from_client_metadata(client_metadata: &ClientMetadataParameters) -> Result<Self, ResponseEncryptionError> {
        let key = client_metadata
            .jwks
            .as_ref()
            .ok_or(ResponseEncryptionError::MissingKeys)?
            .keys
            .iter()
            .find(|key| is_encryption_key(key))
            .ok_or(ResponseEncryptionError::NoSupportedKey)?
            .clone();
        let enc = match &client_metadata.encrypted_response_enc_values_supported {
            None => JweEncryption::A128Gcm,
            Some(supported) => PREFERRED_ENC
                .into_iter()
                .find(|enc| supported.as_ref().iter().any(|name| name == enc.name()))
                .ok_or(ResponseEncryptionError::NoSupportedEncryption)?,
        };
        Ok(Self { key, enc })
    }

    /// The Verifier's key the response is encrypted to.
    pub fn key(&self) -> &Jwk {
        &self.key
    }

    /// The content encryption algorithm.
    pub fn enc(&self) -> JweEncryption {
        self.enc
    }

    /// Encrypts the parameters of `authorization_response`, `state` included. The response this returns has only the
    /// `response` parameter: "The Wallet adds the `response` parameter containing the JWT" (Section 8.3.1).
    pub fn encrypt(
        &self,
        authorization_response: AuthorizationResponse<OID4VP>,
    ) -> Result<AuthorizationResponse<OID4VP>, ResponseEncryptionError> {
        if authorization_response.extension.vp_token().is_none() {
            return Err(ResponseEncryptionError::AlreadyEncrypted);
        }
        let payload =
            serde_json::to_vec(&authorization_response).map_err(|_| ResponseEncryptionError::InvalidPayload)?;
        // `CompactJwe::encrypt` puts the `kid` of the key in the header.
        let jwe = CompactJwe::encrypt(JweHeader::new(JweAlgorithm::EcdhEs, self.enc), &payload, &self.key)?;
        Ok(AuthorizationResponse {
            redirect_uri: authorization_response.redirect_uri,
            state: None,
            extension: AuthorizationResponseParameters::Encrypted(EncryptedResponse {
                response: jwe.to_string(),
            }),
        })
    }
}

/// Whether the Wallet can encrypt to `key`. "The `alg` parameter MUST be present in the JWKs" (Section 8.3), so a key
/// without one is passed over. So is every key that [`CompactJwe::encrypt`] would refuse: chosen, it would leave the
/// Wallet without a response where a later key gives one.
fn is_encryption_key(key: &Jwk) -> bool {
    key.alg() == Some(JweAlgorithm::EcdhEs.name())
        && key.kty() == "EC"
        && key.crv() == Some("P-256")
        && key.key_use().is_none_or(|key_use| key_use == "enc")
        && key.key_ops().is_none_or(allows_encryption)
        && !key.is_private()
        && key.p256_public_bytes().is_ok()
}

/// Whether `key_ops` are those of a key to encrypt to: no signature operation, and none twice (RFC 7517, Section 4.3).
fn allows_encryption(key_ops: &[String]) -> bool {
    let mut seen = HashSet::new();
    key_ops
        .iter()
        .all(|key_op| key_op != "sign" && key_op != "verify" && seen.insert(key_op))
}

/// The parameters of an encrypted response as they are sent: the JWE in `response`.
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct EncryptedResponse {
    pub response: String,
}

impl EncryptedResponse {
    /// The `kid` of the key the response is encrypted to, by which the Verifier finds the request it belongs to: the
    /// `state` is encrypted. `None` when the key had no `kid`. Nothing authenticates it before
    /// [`Self::decrypt`] succeeds with that key.
    pub fn kid(&self) -> Result<Option<String>, ResponseEncryptionError> {
        Ok(CompactJwe::decode(&self.response)?.kid().map(ToString::to_string))
    }

    /// Decrypts the response with the Verifier's `key`. The parameters are those of an unencrypted response, and are
    /// validated like them.
    ///
    /// Encryption does not say who sent the response: anyone can encrypt to the public key of the Verifier (Section
    /// 14.5). `state` and the `nonce` in the presentations bind the response to the request.
    pub async fn decrypt<D: JweDecrypter + ?Sized>(
        &self,
        key: &D,
    ) -> Result<AuthorizationResponse<OID4VP>, ResponseEncryptionError> {
        #[derive(Deserialize)]
        struct Payload {
            state: Option<String>,
            vp_token: VpToken,
        }
        let payload = CompactJwe::decode(&self.response)?.decrypt(key).await?;
        let Payload { state, vp_token } =
            serde_json::from_slice(&payload).map_err(|_| ResponseEncryptionError::InvalidPayload)?;
        Ok(AuthorizationResponse {
            redirect_uri: String::new(),
            state,
            extension: AuthorizationResponseParameters::VpToken { vp_token },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authorization_request::AuthorizationRequestParameters;
    use oid4vc_core::client_metadata::ClientMetadataResource;
    use oid4vc_core::openid4vc_extension::Extension;
    use oid4vc_core::utils::form_urlencoded::{from_form_urlencoded_string, to_form_urlencoded_string};
    use serde_json::{Value, json};

    // OpenID4VP 1.0, Section 8.3: the request, the response to it, its payload and the Verifier's private key.
    const REQUEST: &str = include_str!("../tests/examples/request/encrypted_response.json");
    const RESPONSE: &str = include_str!("../tests/examples/response/encrypted.json");
    const PAYLOAD: &str = include_str!("../tests/examples/response/encrypted_payload.json");
    const PRIVATE_KEY: &str = include_str!("../tests/examples/response/verifier_private_key.json");

    fn value(json: &str) -> Value {
        serde_json::from_str(json).unwrap()
    }

    /// The request of Section 8.3. It leaves out `vp_formats_supported`, "REQUIRED when not available to the Wallet via
    /// another mechanism" (Section 5.1), which this library requires in the request.
    fn request() -> Value {
        let mut request = value(REQUEST);
        request["client_metadata"]["vp_formats_supported"] = json!({ "dc+sd-jwt": {} });
        request
    }

    fn metadata(request: Value) -> ClientMetadataParameters {
        let parameters: AuthorizationRequestParameters = serde_json::from_value(request).unwrap();
        match parameters.client_metadata {
            ClientMetadataResource::ClientMetadata { extension, .. } => extension,
            ClientMetadataResource::ClientMetadataUri(_) => panic!("expected inline metadata"),
        }
    }

    fn verifier_key() -> EcdhKey {
        EcdhKey::from_jwk(&serde_json::from_str(PRIVATE_KEY).unwrap()).unwrap()
    }

    fn plain_response(state: Option<&str>) -> AuthorizationResponse<OID4VP> {
        AuthorizationResponse {
            redirect_uri: "https://client.example.org/post".to_string(),
            state: state.map(ToString::to_string),
            extension: serde_json::from_str(PAYLOAD).unwrap(),
        }
    }

    fn encrypted(response: &AuthorizationResponse<OID4VP>) -> &EncryptedResponse {
        match &response.extension {
            AuthorizationResponseParameters::Encrypted(encrypted) => encrypted,
            AuthorizationResponseParameters::VpToken { .. } => panic!("the response is not encrypted"),
        }
    }

    async fn protect(request: Value) -> anyhow::Result<AuthorizationResponse<OID4VP>> {
        let parameters: AuthorizationRequestParameters = serde_json::from_value(request).unwrap();
        OID4VP::protect_authorization_response(
            &oid4vc_core::http_client().into(),
            &parameters,
            plain_response(Some("s-1")),
        )
        .await
    }

    #[test]
    fn the_request_of_the_specification_keeps_its_keys_and_names_the_first_one() {
        let request = request();
        let metadata = metadata(request.clone());
        assert_eq!(serde_json::to_value(&metadata).unwrap(), request["client_metadata"]);

        // "having been encrypted to the first key", with the `enc` both sides support.
        let encryption = ResponseEncryption::from_client_metadata(&metadata).unwrap();
        assert_eq!(encryption.key().kid(), Some("ac"));
        assert_eq!(encryption.enc(), JweEncryption::A128Gcm);
    }

    #[tokio::test]
    async fn the_response_of_the_specification_decrypts_to_its_payload() {
        let response: AuthorizationResponse<OID4VP> = serde_json::from_str(RESPONSE).unwrap();
        assert_eq!(serde_json::to_value(&response).unwrap(), value(RESPONSE));
        assert_eq!(response.extension.vp_token(), None);
        assert_eq!(encrypted(&response).kid().unwrap().as_deref(), Some("ac"));

        let decrypted = encrypted(&response).decrypt(&verifier_key()).await.unwrap();
        assert_eq!(serde_json::to_value(&decrypted).unwrap(), value(PAYLOAD));
    }

    #[tokio::test]
    async fn a_response_is_sent_as_the_response_parameter_alone_and_reads_back() {
        let encryption = ResponseEncryption::from_client_metadata(&metadata(request())).unwrap();
        let plain = plain_response(Some("s-1"));
        let response = encryption.encrypt(plain.clone()).unwrap();
        assert_eq!(response.redirect_uri, plain.redirect_uri);

        let form = to_form_urlencoded_string(&response).unwrap();
        let (name, jwe) = form.split_once('=').unwrap();
        assert_eq!(name, "response");
        assert!(!jwe.contains(['&', '=']), "{form}");
        assert_eq!(encrypted(&response).kid().unwrap().as_deref(), Some("ac"));

        let received: AuthorizationResponse<OID4VP> = from_form_urlencoded_string(&form).unwrap();
        let decrypted = encrypted(&received).decrypt(&verifier_key()).await.unwrap();
        assert_eq!(decrypted.state, plain.state);
        assert_eq!(decrypted.extension, plain.extension);
    }

    #[test]
    fn enc_is_chosen_from_what_the_verifier_supports() {
        let choose = |enc_values: Option<Value>| {
            let mut request = request();
            let client_metadata = request["client_metadata"].as_object_mut().unwrap();
            client_metadata.remove("encrypted_response_enc_values_supported");
            if let Some(enc_values) = enc_values {
                client_metadata.insert("encrypted_response_enc_values_supported".to_string(), enc_values);
            }
            ResponseEncryption::from_client_metadata(&metadata(request)).map(|encryption| encryption.enc())
        };

        assert_eq!(choose(None).unwrap(), JweEncryption::A128Gcm);
        assert_eq!(choose(Some(json!(["A128GCM"]))).unwrap(), JweEncryption::A128Gcm);
        assert_eq!(choose(Some(json!(["A256GCM"]))).unwrap(), JweEncryption::A256Gcm);
        assert_eq!(
            choose(Some(json!(["A128GCM", "A256GCM"]))).unwrap(),
            JweEncryption::A256Gcm
        );
        assert!(matches!(
            choose(Some(json!(["A128CBC-HS256"]))),
            Err(ResponseEncryptionError::NoSupportedEncryption)
        ));
    }

    #[test]
    fn a_key_that_is_not_for_encryption_with_ecdh_es_on_p256_is_passed_over() {
        type Change = fn(&mut serde_json::Map<String, Value>);
        let with_first_key = |change: Change, others: bool| {
            let mut request = request();
            let keys = request["client_metadata"]["jwks"]["keys"].as_array_mut().unwrap();
            let usable = keys[0].clone();
            change(keys[0].as_object_mut().unwrap());
            if others {
                let mut second = usable;
                second["kid"] = json!("second");
                keys.push(second);
            }
            ResponseEncryption::from_client_metadata(&metadata(request))
        };
        let changes: [Change; 7] = [
            |key| drop(key.remove("alg")),
            |key| drop(key.insert("alg".to_string(), json!("ECDH-ES+A256KW"))),
            |key| drop(key.insert("use".to_string(), json!("sig"))),
            |key| drop(key.insert("key_ops".to_string(), json!(["verify"]))),
            |key| drop(key.insert("key_ops".to_string(), json!(["deriveKey", "deriveKey"]))),
            |key| drop(key.insert("y".to_string(), key["x"].clone())),
            |key| drop(key.insert("d".to_string(), value(PRIVATE_KEY)["d"].clone())),
        ];
        for change in changes {
            assert!(matches!(
                with_first_key(change, false),
                Err(ResponseEncryptionError::NoSupportedKey)
            ));
            assert_eq!(with_first_key(change, true).unwrap().key().kid(), Some("second"));
        }
    }

    /// A [`JwkSet`](oid4vc_core::jwt::JwkSet) that is read leaves out a point that is not on the curve; one that is
    /// built in code does not.
    #[test]
    fn a_key_that_is_not_on_the_curve_is_passed_over_in_a_set_built_in_code() {
        let mut metadata = metadata(request());
        let mut key = value(REQUEST)["client_metadata"]["jwks"]["keys"][0].clone();
        key["y"] = key["x"].clone();
        let keys = &mut metadata.jwks.as_mut().unwrap().keys;
        keys.insert(0, serde_json::from_value(key).unwrap());
        assert_eq!(
            ResponseEncryption::from_client_metadata(&metadata).unwrap().key().kid(),
            Some("ac")
        );
        metadata.jwks.as_mut().unwrap().keys.truncate(1);
        assert!(matches!(
            ResponseEncryption::from_client_metadata(&metadata),
            Err(ResponseEncryptionError::NoSupportedKey)
        ));
    }

    #[test]
    fn keys_of_types_the_library_does_not_know_do_not_hide_the_one_it_encrypts_to() {
        let mut request = request();
        let keys = request["client_metadata"]["jwks"]["keys"].as_array_mut().unwrap();
        for unknown in [
            json!({ "kty": "AKP", "kid": "ml-kem", "use": "enc", "alg": "ML-KEM-768", "pub": "AAAA" }),
            json!({ "kty": "unknown", "kid": "unknown", "use": "enc", "alg": "ECDH-ES" }),
            json!({ "kid": "without-kty" }),
        ] {
            keys.insert(0, unknown);
        }
        let encryption = ResponseEncryption::from_client_metadata(&metadata(request)).unwrap();
        assert_eq!(encryption.key().kid(), Some("ac"));
    }

    #[tokio::test]
    async fn the_response_mode_decides_whether_a_response_is_encrypted() {
        let with_mode = |response_mode: &str| {
            let mut request = request();
            request["response_mode"] = json!(response_mode);
            request
        };

        let response = protect(with_mode("direct_post.jwt")).await.unwrap();
        let decrypted = encrypted(&response).decrypt(&verifier_key()).await.unwrap();
        assert_eq!(decrypted.state.as_deref(), Some("s-1"));

        // Not asked for: sent as it is, also when the Verifier lists keys.
        for response_mode in ["direct_post", "iae_post", "fragment"] {
            let response = protect(with_mode(response_mode)).await.unwrap();
            assert_eq!(response, plain_response(Some("s-1")), "{response_mode}");
        }

        // Asked for in a way that is not supported: no response, rather than one without the protection.
        for response_mode in ["dc_api.jwt", "query.jwt", "jwt"] {
            let error = protect(with_mode(response_mode)).await.unwrap_err();
            assert!(
                matches!(
                    error.downcast_ref(),
                    Some(ResponseEncryptionError::UnsupportedResponseMode(mode)) if mode == response_mode
                ),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn a_response_that_cannot_be_encrypted_is_not_generated() {
        let mut without_keys = request();
        without_keys["response_mode"] = json!("direct_post.jwt");
        without_keys["client_metadata"].as_object_mut().unwrap().remove("jwks");
        let error = protect(without_keys).await.unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(ResponseEncryptionError::MissingKeys)
        ));

        let encryption = ResponseEncryption::from_client_metadata(&metadata(request())).unwrap();
        let once = encryption.encrypt(plain_response(None)).unwrap();
        assert!(matches!(
            encryption.encrypt(once),
            Err(ResponseEncryptionError::AlreadyEncrypted)
        ));
    }

    #[tokio::test]
    async fn a_response_to_another_key_or_without_a_vp_token_is_refused() {
        let encryption = ResponseEncryption::from_client_metadata(&metadata(request())).unwrap();
        let response = encryption.encrypt(plain_response(None)).unwrap();
        assert!(matches!(
            encrypted(&response).decrypt(&EcdhKey::generate().unwrap()).await,
            Err(ResponseEncryptionError::Jwe(JweError::DecryptionFailed))
        ));

        let not_a_jwe = EncryptedResponse {
            response: "eyJ".to_string(),
        };
        assert!(not_a_jwe.kid().is_err());
        assert!(not_a_jwe.decrypt(&verifier_key()).await.is_err());

        // The error does not repeat the payload, which someone may have sent unasked.
        for payload in [
            json!({ "state": "secret-state" }),
            json!("secret"),
            value(RESPONSE),
            json!({ "vp_token": "secret" }),
        ] {
            let jwe = CompactJwe::encrypt(
                JweHeader::new(JweAlgorithm::EcdhEs, JweEncryption::A128Gcm),
                payload.to_string().as_bytes(),
                encryption.key(),
            )
            .unwrap();
            let response = EncryptedResponse {
                response: jwe.to_string(),
            };
            let error = response.decrypt(&verifier_key()).await.unwrap_err();
            assert!(matches!(error, ResponseEncryptionError::InvalidPayload), "{payload}");
            assert!(!format!("{error:?} {error}").contains("secret"));
        }
    }

    #[test]
    fn a_response_with_both_parameters_is_not_read_as_unencrypted() {
        let mut both = value(RESPONSE);
        both["vp_token"] = value(PAYLOAD)["vp_token"].clone();
        let response: AuthorizationResponse<OID4VP> = serde_json::from_value(both).unwrap();
        assert_eq!(response.extension.vp_token(), None);
    }
}
