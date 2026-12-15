use crate::{Sign, Verify};
use anyhow::{Result, anyhow};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use getset::Getters;
use identity_kit::jose::CompactJws;
pub use identity_kit::jose::{DefaultVerifier, Jwk, JwsAlgorithm, JwsHeader, JwsVerifier};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Serialize, Getters)]
pub struct JsonWebToken<C>
where
    C: Serialize,
{
    #[getset(get = "pub")]
    pub header: JwsHeader,
    pub payload: C,
}

impl<C> JsonWebToken<C>
where
    C: Serialize,
{
    pub fn new(header: JwsHeader, payload: C) -> Self {
        JsonWebToken { header, payload }
    }

    pub fn kid(mut self, kid: String) -> Self {
        self.header.kid = Some(kid);
        self
    }
}

/// A JWK Set (RFC 7517, Section 5): the keys an entity publishes, such as the `jwks` of its metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

/// The `alg` values of RFC 7518, Section 3.2: a MAC with a secret both sides hold. No JWT of these protocols is
/// signed with one, and a public key taken for the secret would let anyone who knows it sign.
const SHARED_SECRET_ALGORITHMS: [&str; 3] = ["HS256", "HS384", "HS512"];

/// The protected header of a JWT, read without verifying anything. A JWT signed with a shared secret (`HS256` and the
/// like) is refused, as is one whose `alg` is no [`JwsAlgorithm`].
///
/// A `crit` member is read, not acted on: see [`ensure_no_critical_extension`].
pub fn decode_header(jwt: &str) -> Result<JwsHeader> {
    let mut parts = jwt.split('.');
    let (Some(header), Some(_), Some(_), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(anyhow!("A JWT has three parts separated by `.`."));
    };
    let header = URL_SAFE_NO_PAD
        .decode(header)
        .map_err(|_| anyhow!("The header of the JWT is not base64url."))?;
    let header: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(&header)
        .map_err(|error| anyhow!("The header of the JWT is not a JSON object: {error}"))?;
    match header.get("alg") {
        Some(serde_json::Value::String(algorithm)) if SHARED_SECRET_ALGORITHMS.contains(&algorithm.as_str()) => {
            return Err(anyhow!(
                "A JWT signed with a shared secret ({algorithm}) is not accepted."
            ));
        }
        Some(serde_json::Value::String(algorithm)) if algorithm.parse::<JwsAlgorithm>().is_err() => {
            return Err(anyhow!("Unsupported algorithm {algorithm}"));
        }
        _ => {}
    }
    serde_json::from_value(serde_json::Value::Object(header))
        .map_err(|error| anyhow!("The header of the JWT is malformed: {error}"))
}

#[tracing::instrument(level = "trace", err, skip(jwt))]
pub fn extract_header(jwt: &str) -> Result<(String, JwsAlgorithm)> {
    let header = decode_header(jwt)?;
    if let Some(kid) = header.kid {
        tracing::trace!(algorithm = %header.alg, %kid, "Extracted JWT header");
        Ok((kid, header.alg))
    } else {
        Err(anyhow!("No key identifier found in the header."))
    }
}

/// Verifies the signature of a JWT under `algorithm` with `public_key` and returns its claims. `verifier` checks the
/// signature: [`DefaultVerifier`] for EdDSA, ES256, ES256K and ML-DSA-44, -65 and -87.
///
/// Only the signature is verified: claims such as `exp`, `iss` and `aud` are the caller's to check.
#[tracing::instrument(level = "debug", err, skip(jwt, public_key, verifier))]
pub fn decode<T>(jwt: &str, public_key: &Jwk, algorithm: JwsAlgorithm, verifier: &dyn JwsVerifier) -> Result<T>
where
    T: DeserializeOwned,
{
    verify(jwt, public_key, algorithm, verifier)
}

/// The algorithms whose public keys [`public_jwk`] writes as a JWK and [`decode_with_jwk`] verifies with.
pub const JWK_ALGORITHMS: [JwsAlgorithm; 2] = [JwsAlgorithm::EdDSA, JwsAlgorithm::ES256];

/// Verifies a JWT whose header names its key by value (`jwk`, and no `kid`) with that key, and returns the claims
/// together with the key.
///
/// The signature shows that the sender holds the key, not whose key it is. That is what an OpenID4VCI key proof is
/// for; never use this for a JWT whose signer has to be identified.
#[tracing::instrument(level = "debug", err, skip(jwt, verifier))]
pub fn decode_with_jwk<T>(jwt: &str, verifier: &dyn JwsVerifier) -> Result<(T, Jwk)>
where
    T: DeserializeOwned,
{
    let header = decode_header(jwt)?;
    if header.kid.is_some() {
        return Err(anyhow!("A JWT that names its key by `jwk` must not have a `kid`."));
    }
    ensure_no_critical_extension(jwt)?;
    let jwk = header.jwk.ok_or_else(|| anyhow!("No `jwk` found in the header."))?;

    // The key has to be one the algorithm signs with, in the one form a JWK has for it: a P-256 key with its
    // coordinates split unevenly is not one any consumer of the returned JWK accepts.
    let algorithm = header.alg;
    if !JWK_ALGORITHMS.contains(&algorithm) {
        return Err(anyhow!("Unsupported algorithm {algorithm}"));
    }
    if !is_public_key_of(algorithm, &jwk) {
        return Err(anyhow!("The `jwk` in the header is not a key {algorithm} signs with"));
    }
    // The key is handed back to the caller, who binds a credential to it: never one with its private part.
    if jwk.is_private() {
        return Err(anyhow!("The `jwk` in the header holds a private key."));
    }

    let claims = verify(jwt, &jwk, algorithm, verifier)?;
    Ok((claims, jwk))
}

/// Verifies the signature of a JWT with a key of `jwks` and returns its claims: the key its `kid` names, or, when the
/// header names none, the only key of the set that fits. Only a key that fits is used: one of the type and curve the
/// header's algorithm signs with, for signatures (`use` absent or `sig`, `key_ops` absent or with `verify`), and for
/// that algorithm (`alg` absent or the same; an `AKP` key always names its algorithm). A JWT signed with a shared
/// secret (`HS256` and the like) or with a critical extension (`crit`) is refused. Keys in the header (`jwk`, `x5c`,
/// `jku`, `x5u`) are not looked at.
///
/// `verifier` checks the signature: [`DefaultVerifier`] for EdDSA, ES256, ES256K and ML-DSA, and for RS256 and PS256
/// when the application enables identity-kit's `rsa` feature.
///
/// Only the signature is verified: claims such as `exp`, `iss` and `aud` are the caller's to check.
///
/// For a JWT whose signer published its keys elsewhere, such as the Request Object of an OpenID Federation Relying
/// Party, verified with "the key material the client published in its metadata" ([OpenID Federation 1.0, Section
/// 12.1.1.1.2](https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2)). Whose keys `jwks` holds is the
/// caller's to establish.
#[tracing::instrument(level = "debug", err, skip(jwt, jwks, verifier))]
pub fn decode_with_jwks<T>(jwt: &str, jwks: &JwkSet, verifier: &dyn JwsVerifier) -> Result<T>
where
    T: DeserializeOwned,
{
    let header = decode_header(jwt)?;
    ensure_no_critical_extension(jwt)?;
    let algorithm = header.alg;

    let mut fitting = jwks.keys.iter().filter(|key| {
        let for_signatures = key.key_use().is_none_or(|key_use| key_use == "sig")
            && key
                .key_ops()
                .is_none_or(|operations| operations.iter().any(|operation| operation == "verify"));
        let for_the_algorithm = key
            .alg()
            .is_none_or(|key_algorithm| key_algorithm == algorithm.as_str());
        let named = header.kid.as_deref().is_none_or(|kid| key.kid() == Some(kid));
        for_signatures && for_the_algorithm && named && is_key_of(algorithm, key)
    });
    let key = match (fitting.next(), fitting.next()) {
        (Some(key), None) => key,
        (None, _) => return Err(anyhow!("No key of the JWK Set fits the JWT ({algorithm}).")),
        (Some(_), Some(_)) => {
            return Err(anyhow!("More than one key of the JWK Set fits the JWT ({algorithm})."));
        }
    };

    verify(jwt, key, algorithm, verifier)
}

/// Whether `key` is of the type and curve `algorithm` signs with. An `AKP` key is of one algorithm only, the one its
/// `alg` names (RFC 9964, Section 3).
fn is_key_of(algorithm: JwsAlgorithm, key: &Jwk) -> bool {
    (key.kty(), key.crv()) == algorithm.jwk_type() && (key.kty() != "AKP" || key.alg() == Some(algorithm.as_str()))
}

/// Whether `key` is a well-formed public key of an algorithm of [`JWK_ALGORITHMS`]: an Ed25519 key of 32 bytes for
/// `EdDSA`, a P-256 point with coordinates of 32 bytes each for `ES256`.
fn is_public_key_of(algorithm: JwsAlgorithm, key: &Jwk) -> bool {
    match algorithm {
        JwsAlgorithm::EdDSA => key.ed25519_public_bytes().is_ok(),
        JwsAlgorithm::ES256 => key.p256_public_bytes().is_ok(),
        _ => false,
    }
}

/// Refuses a JWT whose protected header has a `crit` member, whatever its value. RFC 7515, Section 4.1.11: a JWS with
/// a critical extension that is not understood is invalid, and these crates process none. A header type reads
/// `"crit": null` as no member at all, so the header is looked at as it was sent.
pub fn ensure_no_critical_extension(jwt: &str) -> Result<()> {
    if has_header_member(jwt, "crit") {
        return Err(anyhow!(
            "A JWT with a `crit` header is not accepted: no extension is supported."
        ));
    }
    Ok(())
}

/// Whether the protected header of `jwt` has a member `name`, whatever its value (`null` included).
fn has_header_member(jwt: &str, name: &str) -> bool {
    jwt.split('.')
        .next()
        .and_then(|header| URL_SAFE_NO_PAD.decode(header).ok())
        .and_then(|header| serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&header).ok())
        .is_some_and(|header| header.contains_key(name))
}

/// Verifies that `key` signed `jwt` under `algorithm`, the one its header has to name, and reads its claims. Nothing
/// of the claims is validated: no `exp`, `nbf`, `aud`, `iss` or `sub`.
fn verify<T>(jwt: &str, key: &Jwk, algorithm: JwsAlgorithm, verifier: &dyn JwsVerifier) -> Result<T>
where
    T: DeserializeOwned,
{
    // First, for its message: `CompactJws` knows no shared-secret algorithm and would call it unsupported.
    decode_header(jwt)?;
    ensure_no_critical_extension(jwt)?;
    let jws = CompactJws::decode(jwt)?;
    if jws.alg() != algorithm {
        return Err(anyhow!("The JWT is signed with {}, not with {algorithm}.", jws.alg()));
    }
    jws.verify(verifier, key)?;

    // The claims of a JWT are a JSON object (RFC 7519, Section 7.2).
    let claims: serde_json::Map<String, serde_json::Value> = jws.claims()?;
    Ok(serde_json::from_value(serde_json::Value::Object(claims))?)
}

/// Encodes and signs a JWT whose header names the signer's key by `kid`: the key identifier of `signer` for
/// `subject_syntax_type` and the header's algorithm.
#[tracing::instrument(level = "debug", err, skip(signer, claims))]
pub async fn encode<C, S>(signer: Arc<S>, header: JwsHeader, claims: C, subject_syntax_type: &str) -> Result<String>
where
    C: Serialize,
    S: Sign + ?Sized,
{
    let algorithm = header.alg;
    let kid = signer
        .key_id(subject_syntax_type, algorithm)
        .await
        .ok_or_else(|| anyhow!("No key identifier found for signer ({algorithm}, {subject_syntax_type})"))?;

    tracing::debug!(%algorithm, %kid, %subject_syntax_type, "Encoding and signing JWT");

    sign(signer, JsonWebToken::new(header, claims).kid(kid), subject_syntax_type).await
}

/// Encodes and signs a JWT whose header carries the signer's public key as `jwk`, and no `kid`: for a JWT that
/// names its key by value, such as an OpenID4VCI key proof for an issuer that binds credentials to a JWK. The
/// algorithm is one of [`JWK_ALGORITHMS`].
#[tracing::instrument(level = "debug", err, skip(signer, claims))]
pub async fn encode_with_jwk<C, S>(
    signer: Arc<S>,
    mut header: JwsHeader,
    claims: C,
    subject_syntax_type: &str,
) -> Result<String>
where
    C: Serialize,
    S: Sign + Verify + ?Sized,
{
    let algorithm = header.alg;
    let kid = signer
        .key_id(subject_syntax_type, algorithm)
        .await
        .ok_or_else(|| anyhow!("No key identifier found for signer ({algorithm}, {subject_syntax_type})"))?;
    let jwk = canonical_public_jwk(&signer.public_key(&kid).await?, algorithm)?;

    tracing::debug!(%algorithm, %subject_syntax_type, "Encoding and signing JWT with a `jwk` header");

    header.kid = None;
    header.jwk = Some(jwk);
    sign(signer, JsonWebToken::new(header, claims), subject_syntax_type).await
}

/// The public key of `key` as [`public_jwk`] writes it: the members of its type only, so no `kid`, `alg` or `use`, and
/// never a private one.
fn canonical_public_jwk(key: &Jwk, algorithm: JwsAlgorithm) -> Result<Jwk> {
    let not_of_the_algorithm = |_| anyhow!("The key of the signer is not a key {algorithm} signs with");
    match algorithm {
        JwsAlgorithm::EdDSA => public_jwk(&key.ed25519_public_bytes().map_err(not_of_the_algorithm)?, algorithm),
        JwsAlgorithm::ES256 => public_jwk(&key.p256_public_bytes().map_err(not_of_the_algorithm)?, algorithm),
        _ => Err(anyhow!("Unsupported algorithm {algorithm}")),
    }
}

/// A public key as a JWK, for an implementation of [`Verify`] that holds its keys as bytes: the 32 bytes of an Ed25519
/// key for `EdDSA`, the uncompressed SEC1 point of a P-256 key for `ES256`.
pub fn public_jwk(public_key: &[u8], algorithm: JwsAlgorithm) -> Result<Jwk> {
    match (algorithm, public_key) {
        (JwsAlgorithm::EdDSA, key) if key.len() == 32 => Ok(Jwk::from_ed25519_public(key)?),
        (JwsAlgorithm::ES256, [0x04, coordinates @ ..]) if coordinates.len() == 64 => {
            Ok(Jwk::from_p256_public(public_key)?)
        }
        (JwsAlgorithm::EdDSA | JwsAlgorithm::ES256, key) => Err(anyhow!(
            "A public key of {} bytes is not one {algorithm} signs with",
            key.len()
        )),
        _ => Err(anyhow!("Unsupported algorithm {algorithm}")),
    }
}

async fn sign<C, S>(signer: Arc<S>, jwt: JsonWebToken<C>, subject_syntax_type: &str) -> Result<String>
where
    C: Serialize,
    S: Sign + ?Sized,
{
    let algorithm = jwt.header.alg;
    let message = [base64_url_encode(&jwt.header)?, base64_url_encode(&jwt.payload)?].join(".");

    let proof_value = signer.sign(&message, subject_syntax_type, algorithm).await?;
    let signature = URL_SAFE_NO_PAD.encode(proof_value.as_slice());
    let message = [message, signature].join(".");
    Ok(message)
}

pub fn base64_url_encode<T>(value: &T) -> Result<String>
where
    T: ?Sized + Serialize,
{
    Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(value)?.as_slice()))
}

#[cfg(feature = "test-utils")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Validator, Verify,
        test_utils::{KeyStoreSubject, MockVerifier, TestSubject},
    };
    use serde_json::{Value, json};

    #[tokio::test]
    async fn test_encode() {
        let claims = json!({
            "iss": "did:example:123",
            "sub": "did:example:123",
            "aud": "did:example:456",
            "exp": 9223372036854775807i64,
            "iat": 1593436422,
            "nonce": "nonce",
        });
        let subject = TestSubject::new("did:test:123".to_string(), "key_id".to_string()).unwrap();
        let encoded = encode(
            Arc::new(subject),
            JwsHeader::new(JwsAlgorithm::EdDSA),
            claims,
            "did:test",
        )
        .await
        .unwrap();

        let verifier = MockVerifier::new();
        let (kid, algorithm) = extract_header(&encoded).unwrap();
        let public_key = verifier.public_key(&kid).await.unwrap();
        let decoded: Value = decode(&encoded, &public_key, algorithm, &DefaultVerifier).unwrap();

        assert_eq!(
            decoded,
            json!({
                "iss": "did:example:123",
                "sub": "did:example:123",
                "aud": "did:example:456",
                "exp": 9223372036854775807i64,
                "iat": 1593436422,
                "nonce": "nonce",
            })
        )
    }

    #[tokio::test]
    async fn encode_with_jwk_names_the_key_by_value() {
        let claims = json!({ "aud": "https://issuer.example", "iat": 1593436422 });
        let subject = TestSubject::new("did:test:123".to_string(), "key_id".to_string()).unwrap();
        let encoded = encode_with_jwk(
            Arc::new(subject),
            JwsHeader::new(JwsAlgorithm::EdDSA),
            claims.clone(),
            "did:test",
        )
        .await
        .unwrap();

        // "jwk: ... It MUST NOT be present if kid is present" (OpenID4VCI 1.0, Appendix F.1).
        let header = decode_header(&encoded).unwrap();
        assert_eq!(header.kid, None);
        let from_header = header.jwk.unwrap();
        let public_key = MockVerifier::new().public_key("key_id").await.unwrap();
        assert_eq!(
            serde_json::to_value(&from_header).unwrap(),
            json!({ "kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(public_key.ed25519_public_bytes().unwrap()) })
        );

        // The signature verifies with the key the header carries.
        let decoded: Value = decode(&encoded, &from_header, JwsAlgorithm::EdDSA, &DefaultVerifier).unwrap();
        assert_eq!(decoded, claims);
    }

    async fn jwt_naming_its_key_by_jwk(claims: Value) -> String {
        let subject = TestSubject::new("did:test:123".to_string(), "key_id".to_string()).unwrap();
        encode_with_jwk(
            Arc::new(subject),
            JwsHeader::new(JwsAlgorithm::EdDSA),
            claims,
            "did:test",
        )
        .await
        .unwrap()
    }

    /// A JWT the test subject signs with EdDSA, with this `kid`, and a JWK Set entry for the subject's key.
    async fn signed_for_jwks(header: JwsHeader, claims: &Value) -> (String, Jwk) {
        let subject = Arc::new(TestSubject::new("did:test:123".to_string(), "key_id".to_string()).unwrap());
        let jwk = subject.public_key("key_id").await.unwrap();
        let jwt = sign(subject, JsonWebToken::new(header, claims), "did:test")
            .await
            .unwrap();
        (jwt, jwk)
    }

    fn with_kid(header: JwsHeader, kid: &str) -> JwsHeader {
        header.with_kid(kid)
    }

    fn with_crit(mut header: JwsHeader) -> JwsHeader {
        header.crit = Some(vec!["unsupported-extension".to_string()]);
        header
    }

    fn keyed(jwk: Jwk, kid: &str) -> Jwk {
        jwk.with_kid(kid)
    }

    /// Another Ed25519 key.
    fn other_key() -> Jwk {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        public_jwk(key.as_bytes(), JwsAlgorithm::EdDSA).unwrap()
    }

    fn decode_with_jwks<T: DeserializeOwned>(jwt: &str, jwks: &JwkSet) -> Result<T> {
        super::decode_with_jwks(jwt, jwks, &DefaultVerifier)
    }

    fn decode_with_jwk<T: DeserializeOwned>(jwt: &str) -> Result<(T, Jwk)> {
        super::decode_with_jwk(jwt, &DefaultVerifier)
    }

    #[tokio::test]
    async fn decode_with_jwks_verifies_with_the_key_the_kid_names() {
        let claims = json!({ "client_id": "openid_federation:https://verifier.example" });
        let (jwt, jwk) = signed_for_jwks(with_kid(JwsHeader::new(JwsAlgorithm::EdDSA), "signing"), &claims).await;
        let jwks = JwkSet {
            keys: vec![keyed(other_key(), "other"), keyed(jwk, "signing")],
        };

        assert_eq!(decode_with_jwks::<Value>(&jwt, &jwks).unwrap(), claims);
    }

    #[tokio::test]
    async fn decode_with_jwks_refuses_a_kid_the_set_lacks_or_names_another_key_with() {
        let (jwt, jwk) = signed_for_jwks(with_kid(JwsHeader::new(JwsAlgorithm::EdDSA), "signing"), &json!({})).await;

        let without = JwkSet {
            keys: vec![keyed(jwk, "other")],
        };
        let error = decode_with_jwks::<Value>(&jwt, &without).unwrap_err().to_string();
        assert!(error.contains("No key"), "{error}");

        let another_key = JwkSet {
            keys: vec![keyed(other_key(), "signing")],
        };
        let error = decode_with_jwks::<Value>(&jwt, &another_key).unwrap_err().to_string();
        assert!(error.contains("signature verification failed"), "{error}");
    }

    #[tokio::test]
    async fn decode_with_jwks_takes_the_only_fitting_key_when_no_kid_names_one() {
        let (jwt, jwk) = signed_for_jwks(JwsHeader::new(JwsAlgorithm::EdDSA), &json!({})).await;

        let only = JwkSet {
            keys: vec![keyed(jwk.clone(), "signing")],
        };
        assert!(decode_with_jwks::<Value>(&jwt, &only).is_ok());

        let two = JwkSet {
            keys: vec![jwk.clone(), other_key()],
        };
        let error = decode_with_jwks::<Value>(&jwt, &two).unwrap_err().to_string();
        assert!(error.contains("More than one"), "{error}");

        // A key for encryption or for another algorithm does not fit, and leaves the one that does.
        let for_encryption = other_key().with_key_use("enc");
        let for_es256 = other_key().with_alg("ES256");
        let for_eddsa = jwk.with_alg("EdDSA");
        let mixed = JwkSet {
            keys: vec![for_encryption, for_es256, for_eddsa],
        };
        assert!(decode_with_jwks::<Value>(&jwt, &mixed).is_ok());
    }

    #[tokio::test]
    async fn decode_with_jwks_leaves_keys_of_another_type_or_curve_or_operation_out() {
        let (jwt, jwk) = signed_for_jwks(JwsHeader::new(JwsAlgorithm::EdDSA), &json!({})).await;
        let for_encryption: Jwk =
            serde_json::from_value(json!({ "kty": "OKP", "crv": "Ed25519", "x": jwk_x(&jwk) })).unwrap();
        let for_encryption = for_encryption.with_key_ops(["encrypt"]);
        // Keys of a federation entity's `jwks` without `use`: an encryption key and keys for other algorithms.
        let others: Vec<Jwk> = serde_json::from_value(json!([
            { "kty": "OKP", "crv": "X25519", "x": URL_SAFE_NO_PAD.encode([9u8; 32]) },
            {
                "kty": "EC", "crv": "P-256",
                "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
                "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
            },
            { "kty": "RSA", "n": URL_SAFE_NO_PAD.encode([1u8; 256]), "e": "AQAB" }
        ]))
        .unwrap();

        let keys = [others.clone(), vec![for_encryption, jwk]].concat();
        assert!(decode_with_jwks::<Value>(&jwt, &JwkSet { keys }).is_ok());

        let error = decode_with_jwks::<Value>(&jwt, &JwkSet { keys: others })
            .unwrap_err()
            .to_string();
        assert!(error.contains("No key"), "{error}");
    }

    fn jwk_x(jwk: &Jwk) -> String {
        serde_json::to_value(jwk).unwrap()["x"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn decode_with_jwks_refuses_a_key_for_encryption_only() {
        let (jwt, jwk) = signed_for_jwks(JwsHeader::new(JwsAlgorithm::EdDSA), &json!({})).await;
        let jwk = jwk.with_key_use("enc");

        assert!(decode_with_jwks::<Value>(&jwt, &JwkSet { keys: vec![jwk] }).is_err());
    }

    #[test]
    fn decode_with_jwks_refuses_a_shared_secret() {
        // The JWS of RFC 7515, Appendix A.1, made with HS256, and its key.
        let jwt = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9\
            .eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ\
            .dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let jwks: JwkSet = serde_json::from_value(json!({
            "keys": [{
                "kty": "oct",
                "k": "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"
            }]
        }))
        .unwrap();

        let error = decode_with_jwks::<Value>(jwt, &jwks).unwrap_err().to_string();
        assert!(error.contains("shared secret"), "{error}");
    }

    #[tokio::test]
    async fn decode_with_jwks_refuses_a_critical_extension() {
        let header = with_crit(JwsHeader::new(JwsAlgorithm::EdDSA));
        let (jwt, jwk) = signed_for_jwks(header, &json!({})).await;

        let error = decode_with_jwks::<Value>(&jwt, &JwkSet { keys: vec![jwk] })
            .unwrap_err()
            .to_string();
        assert!(error.contains("`crit`"), "{error}");
    }

    #[tokio::test]
    async fn decode_with_jwk_verifies_with_the_key_in_the_header() {
        let claims = json!({ "aud": "https://issuer.example", "iat": 1593436422 });
        let encoded = jwt_naming_its_key_by_jwk(claims.clone()).await;

        let (decoded, jwk): (Value, Jwk) = decode_with_jwk(&encoded).unwrap();

        assert_eq!(decoded, claims);
        assert_eq!(jwk, decode_header(&encoded).unwrap().jwk.unwrap());
    }

    #[tokio::test]
    async fn decode_with_jwk_refuses_a_critical_extension() {
        // Signed correctly, with an extension the sender marks as one that must be understood.
        let subject = TestSubject::new("did:test:123".to_string(), "key_id".to_string()).unwrap();
        let header = with_crit(JwsHeader::new(JwsAlgorithm::EdDSA));
        let encoded = encode_with_jwk(Arc::new(subject), header, json!({ "iat": 1593436422 }), "did:test")
            .await
            .unwrap();
        assert!(decode_header(&encoded).unwrap().crit.is_some());

        let error = decode_with_jwk::<Value>(&encoded).unwrap_err().to_string();

        assert!(error.contains("`crit`"), "{error}");
    }

    #[tokio::test]
    async fn decode_with_jwk_refuses_a_crit_member_that_is_null() {
        // A header type cannot write `"crit": null`, so the JWT is put together and signed by hand.
        let subject = TestSubject::new("did:test:123".to_string(), "key_id".to_string()).unwrap();
        let jwk = subject.public_key("key_id").await.unwrap();
        let signed = |header: Value| {
            let subject = &subject;
            async move {
                let message = [
                    base64_url_encode(&header).unwrap(),
                    base64_url_encode(&json!({ "iat": 1593436422 })).unwrap(),
                ]
                .join(".");
                let signature = subject.sign(&message, "did:test", JwsAlgorithm::EdDSA).await.unwrap();
                [message, URL_SAFE_NO_PAD.encode(signature)].join(".")
            }
        };

        // The control: the same JWT without the member verifies.
        let without_crit = signed(json!({ "typ": "JWT", "alg": "EdDSA", "jwk": jwk })).await;
        assert!(decode_with_jwk::<Value>(&without_crit).is_ok());

        let with_null_crit = signed(json!({ "typ": "JWT", "alg": "EdDSA", "jwk": jwk, "crit": null })).await;
        assert_eq!(decode_header(&with_null_crit).unwrap().crit, None);
        let error = decode_with_jwk::<Value>(&with_null_crit).unwrap_err().to_string();
        assert!(error.contains("`crit`"), "{error}");
    }

    #[test]
    fn decode_with_jwk_refuses_a_p256_key_with_coordinates_of_another_length() {
        // The point of RFC 7515, Appendix A.3.1, with one byte moved from `x` to `y`: the same 64 bytes when joined.
        let x = URL_SAFE_NO_PAD
            .decode("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU")
            .unwrap();
        let y = URL_SAFE_NO_PAD
            .decode("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0")
            .unwrap();
        let (short_x, long_y) = (&x[..31], [&x[31..], &y[..]].concat());
        let jwt_with = |x: &[u8], y: &[u8]| {
            let header = json!({
                "alg": "ES256",
                "jwk": { "kty": "EC", "crv": "P-256", "x": URL_SAFE_NO_PAD.encode(x), "y": URL_SAFE_NO_PAD.encode(y) }
            });
            [
                base64_url_encode(&header).unwrap(),
                base64_url_encode(&json!({})).unwrap(),
                URL_SAFE_NO_PAD.encode([0u8; 64]),
            ]
            .join(".")
        };

        // The well-formed key gets as far as the signature, which is not one of this key.
        let error = decode_with_jwk::<Value>(&jwt_with(&x, &y)).unwrap_err().to_string();
        assert!(!error.contains("is not a key"), "{error}");

        let error = decode_with_jwk::<Value>(&jwt_with(short_x, &long_y))
            .unwrap_err()
            .to_string();
        assert!(error.contains("is not a key ES256 signs with"), "{error}");
    }

    #[tokio::test]
    async fn decode_with_jwk_refuses_a_jwt_that_another_key_signed() {
        let encoded = jwt_naming_its_key_by_jwk(json!({ "aud": "https://issuer.example" })).await;
        let (header, rest) = encoded.split_once('.').unwrap();

        // The same JWT, with another Ed25519 key in its header.
        let mut header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap();
        header["jwk"]["x"] = json!(URL_SAFE_NO_PAD.encode([7u8; 32]));
        let forged = [base64_url_encode(&header).unwrap().as_str(), rest].join(".");

        assert!(decode_with_jwk::<Value>(&forged).is_err());
    }

    #[tokio::test]
    async fn decode_with_jwk_refuses_a_header_that_does_not_name_one_fitting_key() {
        let encoded = jwt_naming_its_key_by_jwk(json!({ "aud": "https://issuer.example" })).await;
        let (header, rest) = encoded.split_once('.').unwrap();
        let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap();
        let with_header = |change: fn(&mut Value)| {
            let mut header = header.clone();
            change(&mut header);
            [base64_url_encode(&header).unwrap().as_str(), rest].join(".")
        };

        // "jwk: ... It MUST NOT be present if kid is present" (OpenID4VCI 1.0, Appendix F.1).
        let with_kid = with_header(|header| header["kid"] = json!("did:test:123#key_id"));
        assert!(decode_with_jwk::<Value>(&with_kid).is_err());

        let without_jwk = with_header(|header| {
            header.as_object_mut().unwrap().remove("jwk");
        });
        assert!(decode_with_jwk::<Value>(&without_jwk).is_err());

        // An Ed25519 key cannot have made an ES256 signature.
        let other_algorithm = with_header(|header| header["alg"] = json!("ES256"));
        assert!(decode_with_jwk::<Value>(&other_algorithm).is_err());

        // A key of an algorithm outside `JWK_ALGORITHMS`.
        let unsupported = with_header(|header| {
            header["alg"] = json!("HS256");
            header["jwk"] = json!({ "kty": "oct", "k": "c2VjcmV0" });
        });
        assert!(decode_with_jwk::<Value>(&unsupported).is_err());
    }

    const ML_DSA: [JwsAlgorithm; 3] = [JwsAlgorithm::MlDsa44, JwsAlgorithm::MlDsa65, JwsAlgorithm::MlDsa87];

    /// A subject with a key for `algorithm`, and a JWT it signed with `claims`.
    async fn signed_by_a_key_for(algorithm: JwsAlgorithm, claims: &Value) -> (Arc<KeyStoreSubject>, String) {
        let subject = Arc::new(KeyStoreSubject::new("did:test:123", "key-1", algorithm).await.unwrap());
        let jwt = encode(subject.clone(), JwsHeader::new(algorithm), claims, "did:test")
            .await
            .unwrap();
        (subject, jwt)
    }

    /// `jwt` with `change` made to its header and the payload and signature left as they are.
    fn with_header(jwt: &str, change: impl FnOnce(&mut Value)) -> String {
        let (header, rest) = jwt.split_once('.').unwrap();
        let mut header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap();
        change(&mut header);
        [base64_url_encode(&header).unwrap().as_str(), rest].join(".")
    }

    #[tokio::test]
    async fn a_jwt_signed_with_ml_dsa_verifies_with_the_key_its_kid_names() {
        let claims = json!({ "iss": "did:test:123", "nonce": "n-0S6_WzA2Mj" });
        for algorithm in ML_DSA {
            let (subject, jwt) = signed_by_a_key_for(algorithm, &claims).await;

            // RFC 9964, Section 3: the algorithm by its name, the key an `AKP` key that names it too.
            let header = decode_header(&jwt).unwrap();
            assert_eq!(serde_json::to_value(&header).unwrap()["alg"], algorithm.as_str());
            assert_eq!(
                extract_header(&jwt).unwrap(),
                ("did:test:123#key-1".to_string(), algorithm)
            );
            let key = subject.public_key("did:test:123#key-1").await.unwrap();
            assert_eq!((key.kty(), key.alg()), ("AKP", Some(algorithm.as_str())));

            let decoded: Value = Validator::Subject(subject).decode(jwt).await.unwrap();
            assert_eq!(decoded, claims, "{algorithm}");
        }
    }

    #[tokio::test]
    async fn a_tampered_ml_dsa_signature_or_payload_is_refused() {
        let (subject, jwt) = signed_by_a_key_for(JwsAlgorithm::MlDsa65, &json!({ "nonce": "n-0S6_WzA2Mj" })).await;
        let validator = Validator::Subject(subject);
        let (message, signature) = jwt.rsplit_once('.').unwrap();

        let mut tampered = URL_SAFE_NO_PAD.decode(signature).unwrap();
        tampered[100] ^= 0x01;
        let tampered_signature = [message, URL_SAFE_NO_PAD.encode(&tampered).as_str()].join(".");
        let error = validator.decode::<Value>(tampered_signature).await.unwrap_err();
        assert!(error.to_string().contains("signature verification failed"), "{error}");

        // The signature of ML-DSA-65 is 3309 bytes (RFC 9964, Section 4): a shorter one is none.
        let truncated = [message, URL_SAFE_NO_PAD.encode(&tampered[..3308]).as_str()].join(".");
        assert!(validator.decode::<Value>(truncated).await.is_err());

        let (header, _) = message.split_once('.').unwrap();
        let other_payload = base64_url_encode(&json!({ "nonce": "another" })).unwrap();
        let tampered_payload = [header, other_payload.as_str(), signature].join(".");
        let error = validator.decode::<Value>(tampered_payload).await.unwrap_err();
        assert!(error.to_string().contains("signature verification failed"), "{error}");
    }

    #[tokio::test]
    async fn a_signature_is_not_verified_under_another_algorithm_than_its_key_has() {
        let claims = json!({ "nonce": "n-0S6_WzA2Mj" });
        let (ml_dsa, ml_dsa_jwt) = signed_by_a_key_for(JwsAlgorithm::MlDsa65, &claims).await;
        let (es256, es256_jwt) = signed_by_a_key_for(JwsAlgorithm::ES256, &claims).await;
        let (ml_dsa_44, _) = signed_by_a_key_for(JwsAlgorithm::MlDsa44, &claims).await;
        // A JWT `subject` signs with its key, over a header that names `claimed` as the algorithm: the signature is
        // one of the key over exactly this JWT.
        let claiming = async |subject: &KeyStoreSubject, claimed: &str| {
            let header = json!({ "alg": claimed, "kid": "did:test:123#key-1" });
            subject.sign_as_is(&header, &claims).await.unwrap()
        };

        // The controls: signed this way under the algorithm of the key, the JWTs verify.
        for (subject, algorithm) in [(&ml_dsa, "ML-DSA-65"), (&es256, "ES256")] {
            let jwt = claiming(subject, algorithm).await;
            let decoded: Value = Validator::Subject(subject.clone()).decode(jwt).await.unwrap();
            assert_eq!(decoded, claims);
        }

        // An ML-DSA signature presented as ES256, verified with the ML-DSA key and with a P-256 key.
        let as_es256 = claiming(&ml_dsa, "ES256").await;
        for subject in [&ml_dsa, &es256] {
            let validator = Validator::Subject(subject.clone());
            assert!(validator.decode::<Value>(as_es256.clone()).await.is_err());
        }
        // An ES256 signature presented as ML-DSA-65, verified with the P-256 key and with an ML-DSA key.
        let as_ml_dsa = claiming(&es256, "ML-DSA-65").await;
        for subject in [&es256, &ml_dsa] {
            let validator = Validator::Subject(subject.clone());
            assert!(validator.decode::<Value>(as_ml_dsa.clone()).await.is_err());
        }
        // An ML-DSA-65 signature presented under another parameter set, verified with a key of either.
        let as_ml_dsa_44 = claiming(&ml_dsa, "ML-DSA-44").await;
        for subject in [&ml_dsa, &ml_dsa_44] {
            let validator = Validator::Subject(subject.clone());
            assert!(validator.decode::<Value>(as_ml_dsa_44.clone()).await.is_err());
        }

        // `decode` is given the algorithm: it has to be the one of the header, and of the key.
        let ml_dsa_key = ml_dsa.public_key("did:test:123#key-1").await.unwrap();
        let es256_key = es256.public_key("did:test:123#key-1").await.unwrap();
        for (jwt, key, algorithm) in [
            (&ml_dsa_jwt, &ml_dsa_key, JwsAlgorithm::ES256),
            (&ml_dsa_jwt, &es256_key, JwsAlgorithm::MlDsa65),
            (&es256_jwt, &es256_key, JwsAlgorithm::MlDsa65),
            (&es256_jwt, &ml_dsa_key, JwsAlgorithm::ES256),
            (&as_es256, &ml_dsa_key, JwsAlgorithm::MlDsa65),
            (&as_ml_dsa, &es256_key, JwsAlgorithm::ES256),
        ] {
            assert!(
                decode::<Value>(jwt, key, algorithm, &DefaultVerifier).is_err(),
                "{algorithm}"
            );
        }
        // The controls: each JWT verifies under its own algorithm and key.
        assert!(decode::<Value>(&ml_dsa_jwt, &ml_dsa_key, JwsAlgorithm::MlDsa65, &DefaultVerifier).is_ok());
        assert!(decode::<Value>(&es256_jwt, &es256_key, JwsAlgorithm::ES256, &DefaultVerifier).is_ok());
    }

    #[tokio::test]
    async fn decode_with_jwks_verifies_ml_dsa_with_the_akp_key_of_its_algorithm() {
        let claims = json!({ "client_id": "openid_federation:https://verifier.example" });
        let (subject, jwt) = signed_by_a_key_for(JwsAlgorithm::MlDsa65, &claims).await;
        let key = subject.public_jwk().clone();
        let (other, _) = signed_by_a_key_for(JwsAlgorithm::MlDsa87, &claims).await;

        // Of two `AKP` keys without a `kid`, only the one of the algorithm fits.
        let jwks = JwkSet {
            keys: vec![other.public_jwk().clone(), other_key(), key.clone()],
        };
        let without_kid = with_header(&jwt, |header| {
            header.as_object_mut().unwrap().remove("kid");
        });
        // The header is signed: without its `kid` the signature is not one of this JWT.
        let error = decode_with_jwks::<Value>(&without_kid, &jwks).unwrap_err().to_string();
        assert!(error.contains("signature verification failed"), "{error}");

        let named = JwkSet {
            keys: vec![other.public_jwk().clone(), key.with_kid("did:test:123#key-1")],
        };
        assert_eq!(decode_with_jwks::<Value>(&jwt, &named).unwrap(), claims);

        let without_the_key = JwkSet {
            keys: vec![other.public_jwk().clone().with_kid("did:test:123#key-1")],
        };
        let error = decode_with_jwks::<Value>(&jwt, &without_the_key)
            .unwrap_err()
            .to_string();
        assert!(error.contains("No key"), "{error}");
    }

    #[tokio::test]
    async fn a_jwt_that_names_its_key_by_jwk_is_not_signed_with_ml_dsa() {
        let (subject, jwt) = signed_by_a_key_for(JwsAlgorithm::MlDsa65, &json!({})).await;

        let error = encode_with_jwk(
            subject.clone(),
            JwsHeader::new(JwsAlgorithm::MlDsa65),
            json!({}),
            "did:test",
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("Unsupported algorithm ML-DSA-65"), "{error}");

        let key = subject.public_jwk().clone();
        let with_jwk = with_header(&jwt, |header| {
            header.as_object_mut().unwrap().remove("kid");
            header["jwk"] = serde_json::to_value(&key).unwrap();
        });
        let error = decode_with_jwk::<Value>(&with_jwk).unwrap_err().to_string();
        assert!(error.contains("Unsupported algorithm ML-DSA-65"), "{error}");
    }

    #[tokio::test]
    async fn decode_with_jwk_refuses_a_key_with_its_private_part() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let header = json!({
            "alg": "EdDSA",
            "jwk": {
                "kty": "OKP", "crv": "Ed25519",
                "x": URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes()),
                "d": URL_SAFE_NO_PAD.encode(key.to_bytes())
            }
        });
        let message = [
            base64_url_encode(&header).unwrap(),
            base64_url_encode(&json!({})).unwrap(),
        ]
        .join(".");
        let signature = ed25519_dalek::Signer::sign(&key, message.as_bytes());
        let jwt = [message, URL_SAFE_NO_PAD.encode(signature.to_bytes())].join(".");

        let error = decode_with_jwk::<Value>(&jwt).unwrap_err().to_string();
        assert!(error.contains("private key"), "{error}");
    }

    #[tokio::test]
    async fn a_jwt_is_verified_by_the_verifier_of_its_validator() {
        /// Knows the key of every `kid` and verifies nothing: every signature is refused, and counted.
        struct Refusing(std::sync::atomic::AtomicUsize);
        impl JwsVerifier for Refusing {
            fn verify(
                &self,
                algorithm: JwsAlgorithm,
                _signing_input: &[u8],
                _signature: &[u8],
                _key: &Jwk,
            ) -> Result<(), identity_kit::jose::VerificationError> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Err(identity_kit::jose::VerificationError::UnsupportedAlgorithm(algorithm))
            }
        }
        struct WithItsOwnVerifier(Refusing);
        #[async_trait::async_trait]
        impl Verify for WithItsOwnVerifier {
            async fn public_key(&self, kid: &str) -> Result<Jwk> {
                MockVerifier::new().public_key(kid).await
            }
            fn jws_verifier(&self) -> &dyn JwsVerifier {
                &self.0
            }
        }
        let subject = TestSubject::new("did:test:123".to_string(), "key_id".to_string()).unwrap();
        let jwt = encode(
            Arc::new(subject),
            JwsHeader::new(JwsAlgorithm::EdDSA),
            json!({}),
            "did:test",
        )
        .await
        .unwrap();

        // The control: the same JWT verifies with the default verifier.
        assert!(
            Validator::Verifier(Arc::new(MockVerifier::new()))
                .decode::<Value>(jwt.clone())
                .await
                .is_ok()
        );

        let verifier = Arc::new(WithItsOwnVerifier(Refusing(Default::default())));
        let error = Validator::Verifier(verifier.clone())
            .decode::<Value>(jwt)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("EdDSA is not supported"), "{error}");
        assert_eq!(verifier.0.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn a_jwt_whose_payload_is_no_json_object_is_refused() {
        // The JWS of RFC 8037, Appendix A.4: signed with EdDSA, its payload the text "Example of Ed25519 signing".
        let jws = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc\
            .hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg";
        let key: Jwk = serde_json::from_value(json!({
            "kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        }))
        .unwrap();

        let error = decode::<Value>(jws, &key, JwsAlgorithm::EdDSA, &DefaultVerifier).unwrap_err();
        assert!(error.to_string().contains("invalid JWS payload"), "{error}");
    }

    #[test]
    fn public_jwk_of_a_p256_key() {
        // The key of RFC 7515, Appendix A.3.1.
        let x = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
        let y = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
        let point = [
            vec![0x04],
            URL_SAFE_NO_PAD.decode(x).unwrap(),
            URL_SAFE_NO_PAD.decode(y).unwrap(),
        ]
        .concat();

        let jwk = public_jwk(&point, JwsAlgorithm::ES256).unwrap();

        assert_eq!(
            serde_json::to_value(jwk).unwrap(),
            json!({ "kty": "EC", "crv": "P-256", "x": x, "y": y })
        );
    }

    #[test]
    fn public_jwk_refuses_a_key_that_does_not_fit_the_algorithm() {
        // A compressed point, an Ed25519 key for ES256, and an algorithm without a JWK form here.
        assert!(public_jwk(&[0x02; 33], JwsAlgorithm::ES256).is_err());
        assert!(public_jwk(&[0x00; 32], JwsAlgorithm::ES256).is_err());
        assert!(public_jwk(&[0x00; 31], JwsAlgorithm::EdDSA).is_err());
        assert!(public_jwk(&[0x00; 32], JwsAlgorithm::RS256).is_err());
    }
}
