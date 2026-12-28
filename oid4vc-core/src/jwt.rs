//! JWTs as these protocols sign and verify them: Request Objects, ID Tokens and key proofs.
//!
//! Every function that verifies takes the algorithms the verifying side accepts and the [`JwsVerifier`] that checks
//! the signature. A JWT signed with another algorithm is refused before a key is looked at (RFC 8725, Section 3.1):
//! the algorithm is never the choice of the token alone.

use crate::{Sign, Verify};
use anyhow::{Result, anyhow, bail, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use getset::Getters;
use identity_kit::jose::CompactJws;
pub use identity_kit::jose::{
    DefaultVerifier, Jwk, JwkError, JwsAlgorithm, JwsHeader, JwsVerifier, KeyType, UnknownAlgorithm, VerificationError,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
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

/// The name of a JWS algorithm as metadata lists it (`id_token_signed_response_alg`, `alg_values`), kept as it was
/// written: an entity may list algorithms this library does not know, and its metadata has to read and write back
/// unchanged. [`Self::algorithm`] is the algorithm of that name when the library knows it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AlgorithmName(String);

impl AlgorithmName {
    pub fn new(name: impl Into<String>) -> Self {
        AlgorithmName(name.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The algorithm of this name, or `None` for a name that is no [`JwsAlgorithm`].
    pub fn algorithm(&self) -> Option<JwsAlgorithm> {
        self.0.parse().ok()
    }
}

impl std::fmt::Display for AlgorithmName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<JwsAlgorithm> for AlgorithmName {
    fn from(algorithm: JwsAlgorithm) -> Self {
        AlgorithmName(algorithm.as_str().to_string())
    }
}

impl From<&str> for AlgorithmName {
    fn from(name: &str) -> Self {
        AlgorithmName(name.to_string())
    }
}

impl From<String> for AlgorithmName {
    fn from(name: String) -> Self {
        AlgorithmName(name)
    }
}

/// A JWK Set (RFC 7517, Section 5): the keys an entity publishes, such as the `jwks` of its metadata.
///
/// Reading one leaves out the entries that are no key this library can read, such as one without a `kty`, with a
/// member of the wrong type, or of a known `kty` without the public members of that type or with a value that is no
/// key of it (an `x` that is not base64url, or not of the length of the curve): "Implementations SHOULD ignore JWKs
/// within a JWK Set that use "kty" values that are not understood by them, that are missing required members, or for
/// which values are out of the supported ranges." An entry of a `kty` or curve the library does not know is kept as
/// it is; no JWT is verified with it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

impl JwkSet {
    /// The first key of the set with this `kid`.
    pub fn find(&self, kid: &str) -> Option<&Jwk> {
        self.keys.iter().find(|key| key.kid() == Some(kid))
    }
}

impl<'de> Deserialize<'de> for JwkSet {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Entries {
            keys: Vec<Value>,
        }
        let keys = Entries::deserialize(deserializer)?
            .keys
            .into_iter()
            .filter_map(|key| serde_json::from_value::<Jwk>(key).ok())
            .filter(holds_a_public_key)
            .collect();
        Ok(JwkSet { keys })
    }
}

/// Whether `key` holds a public key of its type, as far as its members tell. No signature is verified to find out.
///
/// - It has the members its `kty` requires (RFC 7518, Section 6; RFC 8037, Section 2; RFC 9964, Section 3): the ones
///   its thumbprint is made of.
/// - Their values are base64url and in the range of the type: a point of the curve for Ed25519, P-256 and, with the
///   `secp256k1` feature, secp256k1; 32 bytes for X25519; coordinates of the size of the curve for P-384, and for
///   secp256k1 without the feature; an odd RSA modulus of at least 2048 bits with an odd exponent from 3 to below
///   the modulus (RFC 8017, Section 3.1); an ML-DSA key of the length of the parameter set its `alg` names.
///
/// A key of a `kty` or a curve the library does not know, or an `AKP` key of an algorithm it does not know, has
/// nothing it could be checked against and is taken as it is.
fn holds_a_public_key(key: &Jwk) -> bool {
    if matches!(key.thumbprint_sha256(), Err(JwkError::MissingMember(_))) {
        return false;
    }
    match (key.kty(), key.crv()) {
        ("OKP", Some("Ed25519")) => key.ed25519_public_bytes().is_ok(),
        ("OKP", Some("X25519")) => key.x25519_public_bytes().is_ok(),
        ("EC", Some("P-256")) => key.p256_public_bytes().is_ok(),
        ("EC", Some("secp256k1")) => holds_a_secp256k1_point(key),
        ("EC", Some("P-384")) => has_coordinates_of(key, 48),
        ("RSA", _) => key.rsa_public_components().is_ok_and(|(modulus, exponent)| {
            has_2048_bits_or_more(&modulus)
                && is_odd(&modulus)
                && is_odd(&exponent)
                && !is_one(&exponent)
                && is_less_than(&exponent, &modulus)
        }),
        ("AKP", _) => match key.alg().and_then(|algorithm| algorithm.parse::<JwsAlgorithm>().ok()) {
            Some(algorithm) => key
                .pub_key()
                .and_then(|public_key| URL_SAFE_NO_PAD.decode(public_key).ok())
                .is_some_and(|public_key| Jwk::from_ml_dsa_public(algorithm, &public_key).is_ok()),
            None => true,
        },
        _ => true,
    }
}

#[cfg(feature = "secp256k1")]
fn holds_a_secp256k1_point(key: &Jwk) -> bool {
    key.secp256k1_public_bytes().is_ok()
}

/// Without the `secp256k1` feature the curve is not in the build: the coordinates are of its size, no more is known.
#[cfg(not(feature = "secp256k1"))]
fn holds_a_secp256k1_point(key: &Jwk) -> bool {
    has_coordinates_of(key, 32)
}

/// Whether `x` and `y` of `key` are base64url of `size` bytes each: "the full size of a coordinate for the curve"
/// (RFC 7518, Section 6.2.1.2).
fn has_coordinates_of(key: &Jwk, size: usize) -> bool {
    [key.x(), key.y()].into_iter().all(|coordinate| {
        coordinate
            .and_then(|coordinate| URL_SAFE_NO_PAD.decode(coordinate).ok())
            .is_some_and(|coordinate| coordinate.len() == size)
    })
}

/// Whether the big-endian `modulus` of an RSA key, leading zero bytes aside, has 2048 bits or more: "A key of size
/// 2048 bits or larger MUST be used" (RFC 7518, Sections 3.3 and 3.5).
fn has_2048_bits_or_more(modulus: &[u8]) -> bool {
    let leading_zeros = modulus.iter().take_while(|byte| **byte == 0).count();
    match &modulus[leading_zeros..] {
        [most_significant, rest @ ..] => rest.len() > 255 || (rest.len() == 255 && *most_significant >= 0x80),
        [] => false,
    }
}

/// Whether the big-endian `number` is odd. An RSA modulus is a product of odd primes, and an RSA exponent has no
/// factor in common with the even order it is inverted in: neither is even.
fn is_odd(number: &[u8]) -> bool {
    number
        .last()
        .is_some_and(|least_significant| least_significant & 1 == 1)
}

/// Whether the big-endian `number` is 1, leading zero bytes aside.
fn is_one(number: &[u8]) -> bool {
    matches!(number, [leading_zeros @ .., 1] if leading_zeros.iter().all(|byte| *byte == 0))
}

/// Whether the big-endian `number` is less than the big-endian `bound`, leading zero bytes aside.
fn is_less_than(number: &[u8], bound: &[u8]) -> bool {
    let (number, bound) = (without_leading_zeros(number), without_leading_zeros(bound));
    (number.len(), number) < (bound.len(), bound)
}

fn without_leading_zeros(number: &[u8]) -> &[u8] {
    let leading_zeros = number.iter().take_while(|byte| **byte == 0).count();
    &number[leading_zeros..]
}

/// The `alg` values of RFC 7518, Section 3.2: a MAC with a secret both sides hold. No JWT of these protocols is
/// signed with one, and a public key taken for the secret would let anyone who knows it sign.
const SHARED_SECRET_ALGORITHMS: [&str; 3] = ["HS256", "HS384", "HS512"];

/// The header parameters that are a string when present (RFC 7515, Section 4.1).
const STRING_PARAMETERS: [&str; 7] = ["typ", "cty", "kid", "jku", "x5u", "x5t", "x5t#S256"];

/// The protected header of a JWT that was received, with its members as they were sent. See [`decode_header`].
///
/// Reading a header verifies nothing, and does not depend on the algorithm being one this library can verify:
/// [`Self::alg`] is the name as it was sent, [`Self::algorithm`] the algorithm of that name.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub struct Header(Map<String, Value>);

impl Header {
    /// The `alg` as it was sent.
    pub fn alg(&self) -> &str {
        self.string("alg").unwrap_or_default()
    }

    /// The algorithm `alg` names. A shared-secret algorithm (`HS256` and the like) is refused, as is a name that is no
    /// [`JwsAlgorithm`], `none` among them.
    pub fn algorithm(&self) -> Result<JwsAlgorithm> {
        let name = self.alg();
        ensure!(
            !SHARED_SECRET_ALGORITHMS.contains(&name),
            "A JWT signed with a shared secret ({name}) is not accepted."
        );
        name.parse().map_err(|_| anyhow!("Unsupported algorithm {name}"))
    }

    /// The algorithm `alg` names, when it is one of `accepted_algorithms`: what the verifying side listed, asked for
    /// or is configured with. Any other is refused, whatever key or verifier there is for it.
    pub fn algorithm_among(&self, accepted_algorithms: &[JwsAlgorithm]) -> Result<JwsAlgorithm> {
        let algorithm = self.algorithm()?;
        ensure!(
            accepted_algorithms.contains(&algorithm),
            "A JWT signed with {algorithm} is not accepted here."
        );
        Ok(algorithm)
    }

    pub fn typ(&self) -> Option<&str> {
        self.string("typ")
    }

    /// The `kid`, when it is a string. A `kid` that is `null` is no key identifier, but is a member:
    /// [`Self::has`] tells.
    pub fn kid(&self) -> Option<&str> {
        self.string("kid")
    }

    /// Whether the header has a member `name`, whatever its value (`null` included).
    pub fn has(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    /// The member `name` as it was sent.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(name)
    }

    fn string(&self, name: &str) -> Option<&str> {
        self.0.get(name).and_then(Value::as_str)
    }
}

/// The protected header of a JWT, read without verifying anything.
///
/// Refused are a JWT that does not have three parts, and a header
/// - that is no JSON object, or has a member name twice, at any depth (RFC 7515, Section 4: "Header Parameter names
///   within the JOSE Header MUST be unique");
/// - whose `alg` is missing or no string;
/// - with `typ`, `cty`, `kid`, `jku`, `x5u`, `x5t` or `x5t#S256` that is neither a string nor `null`, an `x5c` that is
///   neither an array of strings nor `null`, or a `jwk` that is neither an object nor `null`.
///
/// The algorithm is not looked at: a header with an `alg` this library cannot verify, or will not (`HS256` and the
/// like), reads as any other. [`Header::algorithm`] and the functions that verify refuse those. A `crit` member is
/// read, not acted on: see [`ensure_no_critical_extension`].
pub fn decode_header(jwt: &str) -> Result<Header> {
    let mut parts = jwt.split('.');
    let (Some(header), Some(_), Some(_), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        bail!("A JWT has three parts separated by `.`.");
    };
    let header = URL_SAFE_NO_PAD
        .decode(header)
        .map_err(|_| anyhow!("The header of the JWT is not base64url."))?;
    let header = json_object(&header).map_err(|error| anyhow!("The header of the JWT is malformed: {error}"))?;

    ensure!(
        matches!(header.get("alg"), Some(Value::String(_))),
        "The header of the JWT has no `alg` that is a string."
    );
    for name in STRING_PARAMETERS {
        ensure!(
            matches!(header.get(name), None | Some(Value::Null | Value::String(_))),
            "The `{name}` in the header of the JWT is not a string."
        );
    }
    let is_a_certificate_chain = match header.get("x5c") {
        None | Some(Value::Null) => true,
        Some(Value::Array(certificates)) => certificates.iter().all(Value::is_string),
        Some(_) => false,
    };
    ensure!(
        is_a_certificate_chain,
        "The `x5c` in the header of the JWT is not an array of strings."
    );
    ensure!(
        matches!(header.get("jwk"), None | Some(Value::Null | Value::Object(_))),
        "The `jwk` in the header of the JWT is not an object."
    );
    Ok(Header(header))
}

/// The `kid` and the `alg` of a JWT, as they were sent and without verifying anything. The algorithm is a name, which
/// may be one this library does not verify: see [`Header::algorithm`].
#[tracing::instrument(level = "trace", err, skip(jwt))]
pub fn extract_header(jwt: &str) -> Result<(String, String)> {
    let header = decode_header(jwt)?;
    let Some(kid) = header.kid() else {
        bail!("No key identifier found in the header.");
    };
    tracing::trace!(algorithm = %header.alg(), %kid, "Extracted JWT header");
    Ok((kid.to_string(), header.alg().to_string()))
}

/// Verifies the signature of a JWT with `public_key` and returns its claims.
///
/// - The JWT has to be signed with one of `accepted_algorithms`: the algorithms the caller listed, asked for or is
///   configured with. A JWT signed with another is refused, also when `verifier` could verify it.
/// - `public_key` has to be a key of that algorithm (its type and curve; an `AKP` key names the algorithm in its
///   `alg`) and one for verifying signatures with it: `use` absent or `sig`, `key_ops` absent or with `verify`, `alg`
///   absent or the same.
/// - `verifier` checks the signature: [`DefaultVerifier`] for EdDSA, ES256 and ML-DSA-44, -65 and -87, for ES256K with
///   the `secp256k1` feature (on by default) and for RS256 and PS256 with the `rsa` feature (off by default).
///
/// Only the signature is verified: claims such as `exp`, `iss` and `aud` are the caller's to check.
#[tracing::instrument(level = "debug", err, skip(jwt, public_key, verifier))]
pub fn decode<T>(
    jwt: &str,
    public_key: &Jwk,
    accepted_algorithms: &[JwsAlgorithm],
    verifier: &dyn JwsVerifier,
) -> Result<T>
where
    T: DeserializeOwned,
{
    let header = decode_header(jwt)?;
    let algorithm = header.algorithm_among(accepted_algorithms)?;
    ensure_key_of(algorithm, public_key)?;
    ensure!(
        is_for_verifying(algorithm, public_key),
        "The key is not for verifying signatures of {algorithm} (`use`, `key_ops`, `alg`)."
    );
    verify(jwt, &header, public_key, algorithm, verifier)
}

/// The algorithms whose public keys [`public_jwk`] writes as a JWK and [`decode_with_jwk`] verifies with: EdDSA, ES256
/// and the three parameter sets of ML-DSA.
pub const JWK_ALGORITHMS: [JwsAlgorithm; 5] = [
    JwsAlgorithm::EdDSA,
    JwsAlgorithm::ES256,
    JwsAlgorithm::MlDsa44,
    JwsAlgorithm::MlDsa65,
    JwsAlgorithm::MlDsa87,
];

/// The members of a JWK that are private (RFC 7518, Section 6; RFC 9964, Section 3).
const PRIVATE_JWK_MEMBERS: [&str; 9] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];

/// Verifies a JWT whose header names its key by value (`jwk`, and no `kid`) with that key, and returns the claims
/// together with the key.
///
/// The JWT has to be signed with one of `accepted_algorithms` that is also one of [`JWK_ALGORITHMS`]. The key has to
/// be a public key of that algorithm; a `jwk` with a private member is refused. The key is verified with, and
/// returned, as [`public_jwk`] writes it: `kty`, `crv`, `x` and, for P-256, `y`; for ML-DSA `kty`, `alg` and `pub`.
/// Whatever else the sender put in the `jwk` (`kid`, `use`, `key_ops`, `x5c`, members of its own, and `alg` for a key
/// that is not an `AKP` key) is neither acted on nor returned, so two JWTs with the same key give the same key.
///
/// An ML-DSA key is an `AKP` key (RFC 9964, Section 3), which is a key of one parameter set: its `alg` has to be the
/// `alg` of the header, and its `pub` a public key of that parameter set's length (1312, 1952 or 2592 bytes). A key
/// that is not is refused before the signature is looked at.
///
/// The signature shows that the sender holds the key, not whose key it is. That is what an OpenID4VCI key proof is
/// for; never use this for a JWT whose signer has to be identified.
#[tracing::instrument(level = "debug", err, skip(jwt, verifier))]
pub fn decode_with_jwk<T>(
    jwt: &str,
    accepted_algorithms: &[JwsAlgorithm],
    verifier: &dyn JwsVerifier,
) -> Result<(T, Jwk)>
where
    T: DeserializeOwned,
{
    let header = decode_header(jwt)?;
    let algorithm = header.algorithm_among(accepted_algorithms)?;
    ensure!(JWK_ALGORITHMS.contains(&algorithm), "Unsupported algorithm {algorithm}");
    ensure!(
        !header.has("kid"),
        "A JWT that names its key by `jwk` must not have a `kid`."
    );
    let Some(Value::Object(jwk)) = header.get("jwk") else {
        bail!("No `jwk` found in the header.");
    };

    // The key is handed back to the caller, who binds a credential to it: never one with its private part.
    ensure!(
        !PRIVATE_JWK_MEMBERS.iter().any(|member| jwk.contains_key(*member)),
        "The `jwk` in the header holds a private key."
    );
    // The key has to be one the algorithm signs with, in the one form a JWK has for it: a P-256 key with its
    // coordinates split unevenly, or an `AKP` key of another parameter set than the header names, is not one any
    // consumer of the returned JWK accepts.
    let not_of_the_algorithm = || anyhow!("The `jwk` in the header is not a key {algorithm} signs with");
    let jwk: Jwk = serde_json::from_value(Value::Object(jwk.clone())).map_err(|_| not_of_the_algorithm())?;
    let jwk = canonical_public_jwk(&jwk, algorithm).map_err(|_| not_of_the_algorithm())?;

    let claims = verify(jwt, &header, &jwk, algorithm, verifier)?;
    Ok((claims, jwk))
}

/// Verifies the signature of a JWT with a key of `jwks` and returns its claims: the key its `kid` names, or, when the
/// header names none, the only key of the set that fits.
///
/// - The JWT has to be signed with one of `accepted_algorithms`: the algorithms the caller listed, asked for or is
///   configured with. A JWT signed with another is refused, whatever keys the set holds.
/// - Only a key that fits is used: one of the type and curve the header's algorithm signs with, for signatures (`use`
///   absent or `sig`, `key_ops` absent or with `verify`), for that algorithm (`alg` absent or the same; an `AKP` key
///   always names its algorithm), and with the public key of its type in its members: an entry without them, or with
///   an `x` that is not base64url or not of the length of the curve, fits no JWT. No signature is verified to choose
///   between keys: more than one that fits is an error.
/// - A JWT signed with a shared secret (`HS256` and the like) or with a critical extension (`crit`) is refused.
/// - The JWT is never verified with a key its header carries or points to (`jwk`, `x5c`, `jku`, `x5u`), and nothing is
///   fetched. A header with such a member is read all the same: one with a `jwk` that is no JWK is refused as
///   malformed.
/// - `verifier` checks the signature: [`DefaultVerifier`] for EdDSA, ES256 and ML-DSA-44, -65 and -87, for ES256K
///   with the `secp256k1` feature (on by default) and for RS256 and PS256 with the `rsa` feature (off by default).
///
/// Only the signature is verified: claims such as `exp`, `iss` and `aud` are the caller's to check.
///
/// For a JWT whose signer published its keys elsewhere, such as the Request Object of an OpenID Federation Relying
/// Party, verified with "the key material the client published in its metadata" ([OpenID Federation 1.0, Section
/// 12.1.1.1.2](https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2)). Whose keys `jwks` holds is the
/// caller's to establish.
#[tracing::instrument(level = "debug", err, skip(jwt, jwks, verifier))]
pub fn decode_with_jwks<T>(
    jwt: &str,
    jwks: &JwkSet,
    accepted_algorithms: &[JwsAlgorithm],
    verifier: &dyn JwsVerifier,
) -> Result<T>
where
    T: DeserializeOwned,
{
    let header = decode_header(jwt)?;
    let algorithm = header.algorithm_among(accepted_algorithms)?;

    let mut fitting = jwks.keys.iter().filter(|key| {
        let named = header.kid().is_none_or(|kid| key.kid() == Some(kid));
        named && is_key_of(algorithm, key) && is_for_verifying(algorithm, key) && holds_a_public_key(key)
    });
    let key = match (fitting.next(), fitting.next()) {
        (Some(key), None) => key,
        (None, _) => bail!("No key of the JWK Set fits the JWT ({algorithm})."),
        (Some(_), Some(_)) => bail!("More than one key of the JWK Set fits the JWT ({algorithm})."),
    };

    verify(jwt, &header, key, algorithm, verifier)
}

/// Whether `key` is of the type and curve `algorithm` signs with. An `AKP` key is of one algorithm only, the one its
/// `alg` names (RFC 9964, Section 3).
fn is_key_of(algorithm: JwsAlgorithm, key: &Jwk) -> bool {
    (key.kty(), key.crv()) == algorithm.jwk_type() && (key.kty() != "AKP" || key.alg() == Some(algorithm.as_str()))
}

fn ensure_key_of(algorithm: JwsAlgorithm, key: &Jwk) -> Result<()> {
    ensure!(is_key_of(algorithm, key), "The key is not one {algorithm} signs with.");
    Ok(())
}

/// Whether `key` allows verifying signatures of `algorithm`: for signatures (`use` absent or `sig`, `key_ops` absent
/// or with `verify`), and for that algorithm (`alg` absent or the same).
fn is_for_verifying(algorithm: JwsAlgorithm, key: &Jwk) -> bool {
    key.key_use().is_none_or(|key_use| key_use == "sig")
        && key
            .key_ops()
            .is_none_or(|operations| operations.iter().any(|operation| operation == "verify"))
        && key
            .alg()
            .is_none_or(|key_algorithm| key_algorithm == algorithm.as_str())
}

/// Refuses a JWT whose protected header has a `crit` member, whatever its value. RFC 7515, Section 4.1.11: a JWS with
/// a critical extension that is not understood is invalid, and these crates process none. A header type reads
/// `"crit": null` as no member at all, so the header is looked at as it was sent. Every function of this module that
/// verifies refuses such a JWT itself.
pub fn ensure_no_critical_extension(jwt: &str) -> Result<()> {
    ensure_no_crit(&decode_header(jwt)?)
}

fn ensure_no_crit(header: &Header) -> Result<()> {
    ensure!(
        !header.has("crit"),
        "A JWT with a `crit` header is not accepted: no extension is supported."
    );
    Ok(())
}

/// Verifies that `key` signed `jwt` under `algorithm`, the one its header names, and reads its claims. The checks made
/// here do not depend on `verifier`: no critical extension, and a key of the type and curve of the algorithm. The
/// payload has to be a JSON object without a member name twice (RFC 7519, Sections 4 and 7.2). Nothing of the claims is
/// validated: no `exp`, `nbf`, `aud`, `iss` or `sub`.
fn verify<T>(jwt: &str, header: &Header, key: &Jwk, algorithm: JwsAlgorithm, verifier: &dyn JwsVerifier) -> Result<T>
where
    T: DeserializeOwned,
{
    ensure_no_crit(header)?;
    ensure_key_of(algorithm, key)?;
    let jws = CompactJws::decode(jwt)?;
    ensure!(
        jws.alg() == algorithm,
        "The JWT is signed with {}, not with {algorithm}.",
        jws.alg()
    );
    jws.verify(verifier, key)?;

    let claims = json_object(jws.payload()).map_err(|error| anyhow!("The payload of the JWT is malformed: {error}"))?;
    Ok(serde_json::from_value(Value::Object(claims))?)
}

/// `json` as a JSON object in which no object, at any depth, has a member name twice.
fn json_object(json: &[u8]) -> serde_json::Result<Map<String, Value>> {
    ensure_no_duplicate_members(json)?;
    serde_json::from_slice(json)
}

/// Refuses `json` when an object in it, at any depth, has a member name twice, or when it is not JSON. A parser that
/// keeps the last of two members and one that keeps the first read different things from the same signed bytes (RFC
/// 7515, Section 4 and RFC 7519, Section 4: the names are unique). The functions of this module that read a header or
/// verify a JWT do so themselves; this is for a caller that reads a payload otherwise.
pub fn ensure_no_duplicate_members(json: &[u8]) -> serde_json::Result<()> {
    serde_json::from_slice::<WithoutDuplicateMembers>(json).map(|_| ())
}

/// Reads any JSON value and keeps nothing of it; an object with a member name twice is an error.
struct WithoutDuplicateMembers;

impl<'de> Deserialize<'de> for WithoutDuplicateMembers {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = WithoutDuplicateMembers;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON value")
            }

            fn visit_bool<E>(self, _: bool) -> std::result::Result<Self::Value, E> {
                Ok(WithoutDuplicateMembers)
            }

            fn visit_i64<E>(self, _: i64) -> std::result::Result<Self::Value, E> {
                Ok(WithoutDuplicateMembers)
            }

            fn visit_u64<E>(self, _: u64) -> std::result::Result<Self::Value, E> {
                Ok(WithoutDuplicateMembers)
            }

            fn visit_f64<E>(self, _: f64) -> std::result::Result<Self::Value, E> {
                Ok(WithoutDuplicateMembers)
            }

            fn visit_str<E>(self, _: &str) -> std::result::Result<Self::Value, E> {
                Ok(WithoutDuplicateMembers)
            }

            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(WithoutDuplicateMembers)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error> {
                while seq.next_element::<WithoutDuplicateMembers>()?.is_some() {}
                Ok(WithoutDuplicateMembers)
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> std::result::Result<Self::Value, A::Error> {
                let mut names = std::collections::HashSet::new();
                while let Some(name) = map.next_key::<String>()? {
                    if names.contains(&name) {
                        return Err(serde::de::Error::custom(format_args!("duplicate member `{name}`")));
                    }
                    names.insert(name);
                    map.next_value::<WithoutDuplicateMembers>()?;
                }
                Ok(WithoutDuplicateMembers)
            }
        }

        deserializer.deserialize_any(Visitor)
    }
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
/// algorithm is one of [`JWK_ALGORITHMS`], and the key is written as [`public_jwk`] writes it, whatever other members
/// the key of the signer has. For ML-DSA, the key of the signer has to be an `AKP` key whose `alg` is the algorithm
/// of the header.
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

/// The public key of `key` as [`public_jwk`] writes it: the members of its type only, so no `kid` or `use`, no `alg`
/// unless the key is an `AKP` key, and never a private member.
fn canonical_public_jwk(key: &Jwk, algorithm: JwsAlgorithm) -> Result<Jwk> {
    let not_of_the_algorithm = || anyhow!("The key is not a key {algorithm} signs with");
    match algorithm {
        JwsAlgorithm::EdDSA => public_jwk(
            &key.ed25519_public_bytes().map_err(|_| not_of_the_algorithm())?,
            algorithm,
        ),
        JwsAlgorithm::ES256 => public_jwk(&key.p256_public_bytes().map_err(|_| not_of_the_algorithm())?, algorithm),
        JwsAlgorithm::MlDsa44 | JwsAlgorithm::MlDsa65 | JwsAlgorithm::MlDsa87 => {
            // "The alg JSON Web Key (JWK) parameter ... is REQUIRED for all AKP keys" (RFC 9964, Section 3), and it
            // names the one parameter set the key is of: a key of another set, or of none, is not a key of this
            // algorithm, whatever the length of its `pub`.
            ensure!(
                key.kty() == "AKP" && key.alg() == Some(algorithm.as_str()),
                not_of_the_algorithm()
            );
            let public_key = key
                .pub_key()
                .and_then(|public_key| URL_SAFE_NO_PAD.decode(public_key).ok())
                .ok_or_else(not_of_the_algorithm)?;
            public_jwk(&public_key, algorithm)
        }
        _ => Err(anyhow!("Unsupported algorithm {algorithm}")),
    }
}

/// A public key as a JWK with the members of its type only, for an implementation of [`Verify`] that holds its keys
/// as bytes:
///
/// - `EdDSA`: the 32 bytes of an Ed25519 key, as `kty`, `crv` and `x`;
/// - `ES256`: the uncompressed SEC1 point of a P-256 key, as `kty`, `crv`, `x` and `y`;
/// - `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`: the public key as FIPS 204 encodes it (1312, 1952 or 2592 bytes), as an
///   `AKP` key with `kty`, `alg` and `pub` (RFC 9964, Section 3).
///
/// Bytes of another length are refused, and so are bytes that are no point of the curve. Every byte string of the
/// right length is an ML-DSA public key.
pub fn public_jwk(public_key: &[u8], algorithm: JwsAlgorithm) -> Result<Jwk> {
    match (algorithm, public_key) {
        (JwsAlgorithm::EdDSA, key) if key.len() == 32 => Ok(Jwk::from_ed25519_public(key)?),
        (JwsAlgorithm::ES256, [0x04, coordinates @ ..]) if coordinates.len() == 64 => {
            Ok(Jwk::from_p256_public(public_key)?)
        }
        (JwsAlgorithm::MlDsa44 | JwsAlgorithm::MlDsa65 | JwsAlgorithm::MlDsa87, key) => {
            Jwk::from_ml_dsa_public(algorithm, key)
                .map_err(|_| anyhow!("A public key of {} bytes is not one {algorithm} signs with", key.len()))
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

// Two attributes, not `all(…)`: clippy knows a test module by a plain `cfg(test)`.
#[cfg(test)]
#[cfg(feature = "test-utils")]
mod tests;
