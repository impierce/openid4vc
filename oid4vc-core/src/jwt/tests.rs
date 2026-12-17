use super::*;
use crate::{
    Validator, Verify,
    test_utils::{CountingVerifier, KeyStoreSubject, MockVerifier, TestSubject, WithVerifier},
    utils::did::extract_normalized_did_kid_from_jwt,
};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};

const KID: &str = "did:test:123#key-1";
const ALL: &[JwsAlgorithm] = JwsAlgorithm::ALL;
const ML_DSA: [JwsAlgorithm; 3] = [JwsAlgorithm::MlDsa44, JwsAlgorithm::MlDsa65, JwsAlgorithm::MlDsa87];

/// A subject with a new key for `algorithm`, named [`KID`].
async fn subject(algorithm: JwsAlgorithm) -> Arc<KeyStoreSubject> {
    Arc::new(KeyStoreSubject::new("did:test:123", "key-1", algorithm).await.unwrap())
}

/// `key` with these members only.
fn only(key: &Jwk, members: &[&str]) -> Jwk {
    let mut key = serde_json::to_value(key).unwrap();
    key.as_object_mut()
        .unwrap()
        .retain(|name, _| members.contains(&name.as_str()));
    serde_json::from_value(key).unwrap()
}

/// The key of `subject` with the members of its type only: no `use`, `key_ops` or `kid`, and no `alg` unless the key
/// is an `AKP` key, which is one of its algorithm only.
fn bare_key(subject: &KeyStoreSubject) -> Jwk {
    let key = subject.public_jwk();
    match key.kty() {
        "AKP" => only(key, &["kty", "alg", "pub"]),
        _ => only(key, &["kty", "crv", "x", "y"]),
    }
}

/// A JWT with this header text, an empty object for a payload and a signature that is none.
fn unsigned(header: &str) -> String {
    [
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode("{}"),
        URL_SAFE_NO_PAD.encode([0u8; 64]),
    ]
    .join(".")
}

fn error<T>(result: Result<T>) -> String {
    result.err().expect("an error").to_string()
}

/// Takes every signature for valid, whatever the algorithm and the key, and counts them: what is refused with this
/// verifier is refused by this module.
#[derive(Default)]
struct Permissive(AtomicUsize);

impl Permissive {
    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

impl JwsVerifier for Permissive {
    fn verify(&self, _: JwsAlgorithm, _: &[u8], _: &[u8], _: &Jwk) -> std::result::Result<(), VerificationError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// Resolves every `kid` to `key`, counts the lookups and verifies with a [`Permissive`] verifier.
struct Knowing {
    key: Jwk,
    lookups: AtomicUsize,
    verifier: Permissive,
}

impl Knowing {
    fn new(key: Jwk) -> Arc<Self> {
        Arc::new(Knowing {
            key,
            lookups: AtomicUsize::default(),
            verifier: Permissive::default(),
        })
    }
}

#[async_trait::async_trait]
impl Verify for Knowing {
    async fn public_key(&self, _kid: &str) -> Result<Jwk> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        Ok(self.key.clone())
    }

    fn jws_verifier(&self) -> &dyn JwsVerifier {
        &self.verifier
    }
}

/// Every way a JWT is verified, each over a JWT `subject` signed for it, with the name of the function.
///
/// The header is `{"alg":<the algorithm of the subject>,"kid":<KID>` followed by `header_suffix` and `}`, and for
/// [`decode_with_jwk`] the same with the subject's key as `jwk` in place of the `kid`: `header_suffix` is text, so
/// that a header no JSON value serializes to can be signed. The payload is `payload` as it is.
async fn on_every_path(
    subject: &Arc<KeyStoreSubject>,
    header_suffix: &str,
    payload: &str,
    accepted_algorithms: &[JwsAlgorithm],
) -> Vec<(&'static str, Result<Value>)> {
    let algorithm = subject.algorithm();
    let key = bare_key(subject);
    let with_kid = format!(r#"{{"alg":"{algorithm}","kid":"{KID}"{header_suffix}}}"#);
    let jwt = subject.sign_text(&with_kid, payload).await.unwrap();

    let mut results = vec![
        (
            "Validator::decode",
            Validator::Subject(subject.clone())
                .decode(jwt.clone(), accepted_algorithms)
                .await,
        ),
        ("decode", decode(&jwt, &key, accepted_algorithms, &DefaultVerifier)),
        (
            "decode_with_jwks",
            decode_with_jwks(
                &jwt,
                &JwkSet {
                    keys: vec![key.clone().with_kid(KID)],
                },
                accepted_algorithms,
                &DefaultVerifier,
            ),
        ),
    ];
    if JWK_ALGORITHMS.contains(&algorithm) {
        let with_jwk = format!(
            r#"{{"alg":"{algorithm}","jwk":{}{header_suffix}}}"#,
            serde_json::to_string(&key).unwrap()
        );
        let jwt = subject.sign_text(&with_jwk, payload).await.unwrap();
        let claims = decode_with_jwk(&jwt, accepted_algorithms, &DefaultVerifier).map(|(claims, _)| claims);
        results.push(("decode_with_jwk", claims));
    }
    results
}

/// Asserts that every path refuses with an error that has `message` in it.
fn assert_all_refuse(results: Vec<(&'static str, Result<Value>)>, message: &str, case: &str) {
    for (path, result) in results {
        let error = result
            .err()
            .unwrap_or_else(|| panic!("{path} takes {case}"))
            .to_string();
        assert!(error.contains(message), "{path}, {case}: {error}");
    }
}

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
        claims.clone(),
        "did:test",
    )
    .await
    .unwrap();

    // The header as it is written: `alg` first, and no `typ` unless the caller sets one.
    let header = URL_SAFE_NO_PAD.decode(encoded.split('.').next().unwrap()).unwrap();
    assert_eq!(String::from_utf8(header).unwrap(), r#"{"alg":"EdDSA","kid":"key_id"}"#);

    let verifier = MockVerifier::new();
    let (kid, algorithm) = extract_header(&encoded).unwrap();
    assert_eq!((kid.as_str(), algorithm.as_str()), ("key_id", "EdDSA"));
    let public_key = verifier.public_key(&kid).await.unwrap();
    let decoded: Value = decode(&encoded, &public_key, &[JwsAlgorithm::EdDSA], &DefaultVerifier).unwrap();

    assert_eq!(decoded, claims)
}

// The header, read without verifying.

#[test]
fn decode_header_reads_a_header_whatever_its_algorithm() {
    for alg in [
        "EdDSA", "ES256", "ES512", "RS256", "RS384", "RS512", "PS384", "PS512", "HS256", "none", "Ed25519",
    ] {
        let jwt = unsigned(&format!(
            r##"{{"alg":"{alg}","typ":"oauth-authz-req+jwt","kid":"did:example:123#key-1"}}"##
        ));

        let header = decode_header(&jwt).unwrap();
        assert_eq!(header.alg(), alg);
        assert_eq!(header.typ(), Some("oauth-authz-req+jwt"), "{alg}");
        assert_eq!(header.kid(), Some("did:example:123#key-1"), "{alg}");
        assert_eq!(
            extract_header(&jwt).unwrap(),
            ("did:example:123#key-1".to_string(), alg.to_string())
        );
        assert_eq!(
            extract_normalized_did_kid_from_jwt(&jwt).unwrap(),
            "did:example:123#key-1",
            "{alg}"
        );
    }
}

#[test]
fn the_algorithm_of_a_header_is_one_the_library_knows_and_no_shared_secret() {
    let algorithm = |alg: &str| {
        decode_header(&unsigned(&format!(r#"{{"alg":"{alg}"}}"#)))
            .unwrap()
            .algorithm()
    };

    for known in ALL {
        assert_eq!(algorithm(known.as_str()).unwrap(), *known);
    }
    for shared_secret in ["HS256", "HS384", "HS512"] {
        let error = error(algorithm(shared_secret));
        assert_eq!(
            error,
            format!("A JWT signed with a shared secret ({shared_secret}) is not accepted.")
        );
    }
    for unknown in [
        "RS384", "RS512", "PS384", "PS512", "ES512", "none", "Ed25519", "eddsa", "",
    ] {
        assert_eq!(error(algorithm(unknown)), format!("Unsupported algorithm {unknown}"));
    }
}

#[test]
fn decode_header_refuses_a_member_name_twice() {
    for (header, member) in [
        (r#"{"alg":"EdDSA","alg":"ES256"}"#, "alg"),
        (r#"{"alg":"EdDSA","kid":"a","kid":"b"}"#, "kid"),
        (r#"{"alg":"EdDSA","kid":"a","kid":"a"}"#, "kid"),
        (
            r#"{"alg":"EdDSA","typ":"JWT","kid":"a","typ":"openid4vci-proof+jwt"}"#,
            "typ",
        ),
        (r#"{"alg":"EdDSA","kid":"a","crit":["exp"],"crit":null}"#, "crit"),
        (r#"{"alg":"EdDSA","kid":"a","jwk":{"kty":"OKP","kty":"EC"}}"#, "kty"),
        (r#"{"alg":"EdDSA","kid":"a","extension":[{"a":1,"a":2}]}"#, "a"),
    ] {
        let jwt = unsigned(header);
        let expected = format!("duplicate member `{member}`");

        let error = error(decode_header(&jwt));
        assert!(error.contains(&expected), "{header}: {error}");
        assert!(extract_header(&jwt).is_err(), "{header}");
        assert!(ensure_no_critical_extension(&jwt).is_err(), "{header}");
        assert!(extract_normalized_did_kid_from_jwt(&jwt).is_err(), "{header}");
    }
}

#[test]
fn decode_header_refuses_an_alg_that_is_no_string() {
    for header in [
        r#"{"alg":{"EdDSA":null},"kid":"a"}"#,
        r#"{"alg":["EdDSA"],"kid":"a"}"#,
        r#"{"alg":null,"kid":"a"}"#,
        r#"{"alg":1,"kid":"a"}"#,
        r#"{"kid":"a"}"#,
        r#"{}"#,
    ] {
        let jwt = unsigned(header);

        assert_eq!(
            error(decode_header(&jwt)),
            "The header of the JWT has no `alg` that is a string.",
            "{header}"
        );
        assert!(extract_header(&jwt).is_err(), "{header}");
        assert!(extract_normalized_did_kid_from_jwt(&jwt).is_err(), "{header}");
    }
}

#[test]
fn decode_header_refuses_a_member_of_the_wrong_type() {
    for (header, message) in [
        (
            r#"{"alg":"EdDSA","kid":1}"#,
            "The `kid` in the header of the JWT is not a string.",
        ),
        (
            r#"{"alg":"EdDSA","kid":["a"]}"#,
            "The `kid` in the header of the JWT is not a string.",
        ),
        (
            r#"{"alg":"EdDSA","typ":["JWT"]}"#,
            "The `typ` in the header of the JWT is not a string.",
        ),
        (
            r#"{"alg":"EdDSA","cty":{}}"#,
            "The `cty` in the header of the JWT is not a string.",
        ),
        (
            r#"{"alg":"EdDSA","jku":1}"#,
            "The `jku` in the header of the JWT is not a string.",
        ),
        (
            r#"{"alg":"EdDSA","x5u":true}"#,
            "The `x5u` in the header of the JWT is not a string.",
        ),
        (
            r#"{"alg":"EdDSA","x5t":1}"#,
            "The `x5t` in the header of the JWT is not a string.",
        ),
        (
            r#"{"alg":"EdDSA","x5t#S256":1}"#,
            "The `x5t#S256` in the header of the JWT is not a string.",
        ),
        (
            r#"{"alg":"EdDSA","x5c":"MIIB"}"#,
            "The `x5c` in the header of the JWT is not an array of strings.",
        ),
        (
            r#"{"alg":"EdDSA","x5c":[1]}"#,
            "The `x5c` in the header of the JWT is not an array of strings.",
        ),
        (
            r#"{"alg":"EdDSA","x5c":{}}"#,
            "The `x5c` in the header of the JWT is not an array of strings.",
        ),
        (
            r#"{"alg":"EdDSA","jwk":"key"}"#,
            "The `jwk` in the header of the JWT is not an object.",
        ),
        (
            r#"{"alg":"EdDSA","jwk":[]}"#,
            "The `jwk` in the header of the JWT is not an object.",
        ),
    ] {
        assert_eq!(error(decode_header(&unsigned(header))), message, "{header}");
    }
}

#[test]
fn a_header_member_that_is_null_is_a_member_without_a_value() {
    let header = decode_header(&unsigned(
        r#"{"alg":"EdDSA","typ":null,"kid":null,"jwk":null,"x5c":null,"crit":null}"#,
    ))
    .unwrap();

    for member in ["typ", "kid", "jwk", "x5c", "crit"] {
        assert!(header.has(member), "{member}");
        assert_eq!(header.get(member), Some(&Value::Null), "{member}");
    }
    assert_eq!((header.typ(), header.kid()), (None, None));
    assert!(!header.has("jku"));

    let with_values = decode_header(&unsigned(r#"{"alg":"EdDSA","x5c":["MIIB"],"jwk":{"kty":"OKP"}}"#)).unwrap();
    assert_eq!(with_values.get("x5c"), Some(&json!(["MIIB"])));
    assert_eq!(with_values.get("jwk"), Some(&json!({ "kty": "OKP" })));
}

#[test]
fn decode_header_refuses_what_is_no_jwt() {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA"}"#);
    for (jwt, message) in [
        (header.clone(), "three parts"),
        (format!("{header}.e30"), "three parts"),
        (format!("{header}.e30.AA.AA"), "three parts"),
        ("%%%.e30.AA".to_string(), "not base64url"),
        (format!("{header}=.e30.AA"), "not base64url"),
        (unsigned(r#"["alg","EdDSA"]"#), "malformed"),
        (unsigned(r#""EdDSA""#), "malformed"),
        (unsigned("not JSON"), "malformed"),
        (unsigned(r#"{"alg":"EdDSA"} {}"#), "malformed"),
    ] {
        let error = error(decode_header(&jwt));
        assert!(error.contains(message), "{jwt}: {error}");
    }
}

#[tokio::test]
async fn ensure_no_critical_extension_refuses_a_crit_member_whatever_its_value() {
    assert!(ensure_no_critical_extension(&unsigned(r#"{"alg":"EdDSA"}"#)).is_ok());

    for crit in ["null", "[]", r#"["exp"]"#, "true"] {
        let error = error(ensure_no_critical_extension(&unsigned(&format!(
            r#"{{"alg":"EdDSA","crit":{crit}}}"#
        ))));
        assert_eq!(
            error,
            "A JWT with a `crit` header is not accepted: no extension is supported."
        );
    }
}

// What every path checks.

#[tokio::test]
async fn every_path_verifies_a_jwt_signed_with_an_accepted_algorithm() {
    let payload = r#"{"iss":"did:test:123","nonce":"n-0S6_WzA2Mj"}"#;
    for algorithm in [JwsAlgorithm::EdDSA, JwsAlgorithm::ES256, JwsAlgorithm::MlDsa44] {
        let subject = subject(algorithm).await;

        for accepted_algorithms in [&[algorithm][..], &[JwsAlgorithm::MlDsa87, algorithm][..], ALL] {
            let results = on_every_path(&subject, r#","typ":"JWT""#, payload, accepted_algorithms).await;
            assert_eq!(results.len(), 4);
            for (path, result) in results {
                let claims = result.unwrap_or_else(|error| panic!("{path}, {algorithm}: {error}"));
                assert_eq!(claims, json!({ "iss": "did:test:123", "nonce": "n-0S6_WzA2Mj" }));
            }
        }
    }
}

#[tokio::test]
async fn every_path_refuses_a_jwt_signed_with_an_algorithm_the_caller_does_not_accept() {
    for (accepted, signed_with) in [
        (JwsAlgorithm::MlDsa65, JwsAlgorithm::EdDSA),
        (JwsAlgorithm::MlDsa65, JwsAlgorithm::ES256),
        (JwsAlgorithm::MlDsa87, JwsAlgorithm::MlDsa44),
        (JwsAlgorithm::EdDSA, JwsAlgorithm::MlDsa44),
        (JwsAlgorithm::EdDSA, JwsAlgorithm::ES256),
        (JwsAlgorithm::ES256, JwsAlgorithm::EdDSA),
    ] {
        let subject = subject(signed_with).await;
        let message = format!("A JWT signed with {signed_with} is not accepted here.");

        let results = on_every_path(&subject, "", "{}", &[accepted]).await;
        assert_all_refuse(results, &message, &format!("{signed_with} for {accepted}"));

        // No list, no algorithm: there is no default.
        let results = on_every_path(&subject, "", "{}", &[]).await;
        assert_all_refuse(results, &message, &format!("{signed_with} for no algorithm"));
    }
}

#[tokio::test]
async fn an_algorithm_that_is_not_accepted_is_refused_before_a_key_is_looked_up() {
    let subject = subject(JwsAlgorithm::ES256).await;
    let jwt = encode(
        subject.clone(),
        JwsHeader::new(JwsAlgorithm::ES256),
        json!({}),
        "did:test",
    )
    .await
    .unwrap();
    let resolver = Knowing::new(bare_key(&subject));
    let validator = Validator::Verifier(resolver.clone());

    let error = error(validator.decode::<Value>(jwt.clone(), &[JwsAlgorithm::MlDsa65]).await);
    assert_eq!(error, "A JWT signed with ES256 is not accepted here.");
    assert_eq!(resolver.lookups.load(Ordering::SeqCst), 0);
    assert_eq!(resolver.verifier.count(), 0);

    // The control: accepted, its key is looked up and its signature given to the verifier.
    assert!(validator.decode::<Value>(jwt, &[JwsAlgorithm::ES256]).await.is_ok());
    assert_eq!(resolver.lookups.load(Ordering::SeqCst), 1);
    assert_eq!(resolver.verifier.count(), 1);
}

/// The JWS of RFC 7515, Appendix A.1, made with HS256, and its key.
const HS256_JWT: &str = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9\
    .eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ\
    .dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

fn hs256_key() -> Jwk {
    serde_json::from_value(json!({
        "kty": "oct",
        "k": "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"
    }))
    .unwrap()
}

#[tokio::test]
async fn a_shared_secret_or_an_unknown_algorithm_is_refused_where_verification_starts() {
    // With a verifier that takes any signature, and with a key of the name in reach: the refusal is by the name of
    // the algorithm, whatever the caller accepts.
    let key = hs256_key();
    let jwks = JwkSet {
        keys: vec![key.clone()],
    };
    let shared_secret = "A JWT signed with a shared secret (HS256) is not accepted.";
    let verifier = Permissive::default();

    assert_eq!(error(decode::<Value>(HS256_JWT, &key, ALL, &verifier)), shared_secret);
    assert_eq!(
        error(decode_with_jwks::<Value>(HS256_JWT, &jwks, ALL, &verifier)),
        shared_secret
    );
    let resolver = Knowing::new(key.clone());
    let with_kid = unsigned(r#"{"alg":"HS256","kid":"key-1"}"#);
    assert_eq!(
        error(
            Validator::Verifier(resolver.clone())
                .decode::<Value>(with_kid, ALL)
                .await
        ),
        shared_secret
    );
    assert_eq!(resolver.lookups.load(Ordering::SeqCst), 0);
    let with_jwk = unsigned(r#"{"alg":"HS256","jwk":{"kty":"oct","k":"c2VjcmV0"}}"#);
    assert_eq!(
        error(decode_with_jwk::<Value>(&with_jwk, ALL, &verifier)),
        shared_secret
    );

    for unknown in ["none", "RS384", "RS512", "PS384", "PS512", "ES512", "Ed25519"] {
        let message = format!("Unsupported algorithm {unknown}");
        let jwt = unsigned(&format!(r#"{{"alg":"{unknown}","kid":"key-1"}}"#));

        assert_eq!(error(decode::<Value>(&jwt, &key, ALL, &verifier)), message);
        assert_eq!(error(decode_with_jwks::<Value>(&jwt, &jwks, ALL, &verifier)), message);
        assert_eq!(
            error(Validator::Verifier(resolver.clone()).decode::<Value>(jwt, ALL).await),
            message
        );
        let with_jwk = unsigned(&format!(
            r#"{{"alg":"{unknown}","jwk":{{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}}}}"#
        ));
        assert_eq!(error(decode_with_jwk::<Value>(&with_jwk, ALL, &verifier)), message);
    }
    assert_eq!(verifier.count(), 0);
}

#[tokio::test]
async fn every_path_refuses_a_critical_extension() {
    let subject = subject(JwsAlgorithm::EdDSA).await;

    // Signed correctly, with a `crit` member: an extension that must be understood, an empty list, and `null`, which a
    // header type reads as no member.
    for crit in [r#"["exp"]"#, r#"["unsupported-extension"]"#, "[]", "null"] {
        let results = on_every_path(&subject, &format!(r#","crit":{crit}"#), "{}", ALL).await;
        assert_all_refuse(results, "A JWT with a `crit` header is not accepted", crit);
    }

    // RFC 7797: a payload that is not base64url-encoded is no JWT of these protocols.
    for results in [
        on_every_path(&subject, r#","b64":false"#, "{}", ALL).await,
        on_every_path(&subject, r#","b64":false,"crit":["b64"]"#, "{}", ALL).await,
    ] {
        for (path, result) in results {
            assert!(result.is_err(), "{path}");
        }
    }
}

#[tokio::test]
async fn every_path_refuses_a_payload_that_is_no_json_object() {
    let subject = subject(JwsAlgorithm::EdDSA).await;

    // Each is signed correctly: the refusal is of the payload.
    for payload in [
        r#"["iss","did:test:123"]"#,
        r#""did:test:123""#,
        "42",
        "null",
        "true",
        "",
        "Example of Ed25519 signing",
        r#"{"iss":"did:test:123"} {}"#,
    ] {
        let results = on_every_path(&subject, "", payload, ALL).await;
        assert_all_refuse(results, "The payload of the JWT is malformed", payload);
    }
}

#[tokio::test]
async fn every_path_refuses_a_member_name_twice_in_the_header_or_the_payload() {
    let subject = subject(JwsAlgorithm::EdDSA).await;

    for (payload, member) in [
        (
            r#"{"aud":"https://issuer.example","aud":"https://another.example"}"#,
            "aud",
        ),
        (r#"{"nonce":"a","iat":1,"nonce":"b"}"#, "nonce"),
        (r#"{"exp":1,"exp":9999999999}"#, "exp"),
        (r#"{"iss":"did:test:123","iss":"did:test:123"}"#, "iss"),
        (r#"{"vp":{"id":"a","id":"b"}}"#, "id"),
        (r#"{"credentials":[{"type":"a","type":"b"}]}"#, "type"),
    ] {
        let results = on_every_path(&subject, "", payload, ALL).await;
        assert_all_refuse(results, &format!("duplicate member `{member}`"), payload);
    }

    for (header_suffix, member) in [
        (r#","alg":"EdDSA""#, "alg"),
        (r#","alg":"ES256""#, "alg"),
        (r#","typ":"JWT","typ":"JWT""#, "typ"),
        (r#","extension":{"a":1,"a":2}"#, "a"),
    ] {
        let results = on_every_path(&subject, header_suffix, "{}", ALL).await;
        assert_all_refuse(results, &format!("duplicate member `{member}`"), header_suffix);
    }
}

#[tokio::test]
async fn a_member_name_twice_is_refused_in_typed_claims_too() {
    let subject = subject(JwsAlgorithm::EdDSA).await;
    let header = format!(r#"{{"alg":"EdDSA","kid":"{KID}"}}"#);
    let jwt = subject
        .sign_text(
            &header,
            r#"{"aud":"https://issuer.example","aud":"https://another.example"}"#,
        )
        .await
        .unwrap();

    let error = error(
        Validator::Subject(subject)
            .decode::<crate::RFC7519Claims>(jwt, ALL)
            .await,
    );
    assert!(error.contains("duplicate member `aud`"), "{error}");
}

// The key, whatever the verifier.

#[tokio::test]
async fn a_key_that_is_not_of_the_algorithm_is_refused_whatever_the_verifier() {
    let ed25519 = bare_key(&*subject(JwsAlgorithm::EdDSA).await);
    let p256 = bare_key(&*subject(JwsAlgorithm::ES256).await);
    let ml_dsa_44 = subject(JwsAlgorithm::MlDsa44).await.public_jwk().clone();
    let ml_dsa_65 = subject(JwsAlgorithm::MlDsa65).await.public_jwk().clone();
    // RFC 9964, Section 3: an `AKP` key names its algorithm. One that does not is a key of none.
    let akp_without_alg = only(&ml_dsa_65, &["kty", "pub"]);
    let secp256k1: Jwk = {
        let mut key = serde_json::to_value(&p256).unwrap();
        key["crv"] = json!("secp256k1");
        serde_json::from_value(key).unwrap()
    };

    for (alg, key) in [
        ("ES256", &ed25519),
        ("EdDSA", &p256),
        ("ES256", &secp256k1),
        ("ES256K", &p256),
        ("ES256", &ml_dsa_65),
        ("ML-DSA-65", &p256),
        ("ML-DSA-65", &ml_dsa_44),
        ("ML-DSA-44", &ml_dsa_65),
        ("ML-DSA-65", &akp_without_alg),
        ("RS256", &ed25519),
    ] {
        let jwt = unsigned(&format!(r#"{{"alg":"{alg}","kid":"{KID}"}}"#));
        let message = format!("The key is not one {alg} signs with.");
        let verifier = Permissive::default();

        assert_eq!(error(decode::<Value>(&jwt, key, ALL, &verifier)), message);
        let resolver = Knowing::new(key.clone());
        assert_eq!(
            error(
                Validator::Verifier(resolver.clone())
                    .decode::<Value>(jwt.clone(), ALL)
                    .await
            ),
            message
        );
        // In a JWK Set such a key is not one that fits.
        let jwks = JwkSet {
            keys: vec![key.clone().with_kid(KID)],
        };
        assert_eq!(
            error(decode_with_jwks::<Value>(&jwt, &jwks, ALL, &verifier)),
            format!("No key of the JWK Set fits the JWT ({alg}).")
        );
        assert_eq!(verifier.count() + resolver.verifier.count(), 0, "{alg}");
    }

    // The control: a key of the algorithm gets as far as the verifier.
    let jwt = unsigned(&format!(r#"{{"alg":"ML-DSA-65","kid":"{KID}"}}"#));
    let verifier = Permissive::default();
    assert!(decode::<Value>(&jwt, &ml_dsa_65, ALL, &verifier).is_ok());
    assert_eq!(verifier.count(), 1);
}

#[tokio::test]
async fn a_key_that_is_not_for_verifying_with_the_algorithm_is_refused_whatever_the_verifier() {
    let key = bare_key(&*subject(JwsAlgorithm::EdDSA).await);
    let jwt = unsigned(&format!(r#"{{"alg":"EdDSA","kid":"{KID}"}}"#));

    for restricted in [
        key.clone().with_key_use("enc"),
        key.clone().with_key_ops(["sign"]),
        key.clone().with_key_ops(["encrypt", "decrypt"]),
        key.clone().with_key_ops(Vec::<String>::new()),
        key.clone().with_alg("ES256"),
        key.clone().with_alg("Ed25519"),
    ] {
        let verifier = Permissive::default();
        let case = serde_json::to_string(&restricted).unwrap();

        assert_eq!(
            error(decode::<Value>(&jwt, &restricted, ALL, &verifier)),
            "The key is not for verifying signatures of EdDSA (`use`, `key_ops`, `alg`).",
            "{case}"
        );
        let resolver = Knowing::new(restricted.clone());
        assert!(
            Validator::Verifier(resolver.clone())
                .decode::<Value>(jwt.clone(), ALL)
                .await
                .is_err(),
            "{case}"
        );
        let jwks = JwkSet {
            keys: vec![restricted.with_kid(KID)],
        };
        assert_eq!(
            error(decode_with_jwks::<Value>(&jwt, &jwks, ALL, &verifier)),
            "No key of the JWK Set fits the JWT (EdDSA).",
            "{case}"
        );
        assert_eq!(verifier.count() + resolver.verifier.count(), 0, "{case}");
    }

    // The controls: a key for signatures, for verifying, for this algorithm.
    for allowed in [
        key.clone(),
        key.clone().with_key_use("sig"),
        key.clone().with_key_ops(["sign", "verify"]),
        key.clone().with_alg("EdDSA"),
    ] {
        let verifier = Permissive::default();
        assert!(decode::<Value>(&jwt, &allowed, ALL, &verifier).is_ok());
        let jwks = JwkSet {
            keys: vec![allowed.with_kid(KID)],
        };
        assert!(decode_with_jwks::<Value>(&jwt, &jwks, ALL, &verifier).is_ok());
        assert_eq!(verifier.count(), 2);
    }
}

// The order of the checks, and a key the header carries.

#[tokio::test]
async fn the_algorithm_is_checked_before_the_key_and_the_key_before_the_rest_of_the_header() {
    let key = bare_key(&*subject(JwsAlgorithm::EdDSA).await);
    let p256 = bare_key(&*subject(JwsAlgorithm::ES256).await);
    let jwks = |key: &Jwk| JwkSet {
        keys: vec![key.clone().with_kid(KID)],
    };
    let verifier = Permissive::default();

    // An algorithm that is not accepted, with a key that does not fit and a critical extension: the algorithm is
    // what is refused, also by `decode_with_jwk` for a header with a `kid` or without a `jwk`.
    for (header, accepted_algorithms, refusal) in [
        (
            format!(r#"{{"alg":"HS256","kid":"{KID}","jwk":{{"kty":"oct","k":"AAAA"}},"crit":["exp"]}}"#),
            ALL,
            "A JWT signed with a shared secret (HS256) is not accepted.",
        ),
        (
            format!(r#"{{"alg":"EdDSA","kid":"{KID}","crit":["exp"]}}"#),
            &[JwsAlgorithm::ES256][..],
            "A JWT signed with EdDSA is not accepted here.",
        ),
    ] {
        let jwt = unsigned(&header);
        let with_the_key = decode::<Value>(&jwt, &p256, accepted_algorithms, &verifier);
        assert_eq!(error(with_the_key), refusal);
        let with_the_set = decode_with_jwks::<Value>(&jwt, &jwks(&p256), accepted_algorithms, &verifier);
        assert_eq!(error(with_the_set), refusal);
        let with_the_jwk = decode_with_jwk::<Value>(&jwt, accepted_algorithms, &verifier);
        assert_eq!(error(with_the_jwk), refusal);
    }
    // The same for an algorithm `decode_with_jwk` takes from no caller.
    let es256k = unsigned(&format!(r#"{{"alg":"ES256K","kid":"{KID}"}}"#));
    assert_eq!(
        error(decode_with_jwk::<Value>(&es256k, ALL, &verifier)),
        "Unsupported algorithm ES256K"
    );

    // An accepted algorithm, a key that does not fit and a critical extension: the key is what is refused.
    let with_crit = unsigned(&format!(r#"{{"alg":"EdDSA","kid":"{KID}","crit":["exp"]}}"#));
    assert_eq!(
        error(decode::<Value>(&with_crit, &p256, ALL, &verifier)),
        "The key is not one EdDSA signs with."
    );
    assert_eq!(
        error(decode::<Value>(
            &with_crit,
            &key.clone().with_key_use("enc"),
            ALL,
            &verifier
        )),
        "The key is not for verifying signatures of EdDSA (`use`, `key_ops`, `alg`)."
    );
    assert_eq!(
        error(decode_with_jwks::<Value>(&with_crit, &jwks(&p256), ALL, &verifier)),
        "No key of the JWK Set fits the JWT (EdDSA)."
    );
    assert_eq!(
        error(decode_with_jwk::<Value>(&with_crit, ALL, &verifier)),
        "A JWT that names its key by `jwk` must not have a `kid`."
    );

    // A key that fits: the critical extension is refused, before what else the header has.
    let with_crit_and_b64 = unsigned(&format!(
        r#"{{"alg":"EdDSA","kid":"{KID}","crit":["b64"],"b64":false}}"#
    ));
    for refused in [
        decode::<Value>(&with_crit_and_b64, &key, ALL, &verifier),
        decode_with_jwks::<Value>(&with_crit_and_b64, &jwks(&key), ALL, &verifier),
    ] {
        assert_eq!(
            error(refused),
            "A JWT with a `crit` header is not accepted: no extension is supported."
        );
    }
    assert_eq!(verifier.count(), 0);
}

#[tokio::test]
async fn a_b64_member_that_is_not_true_is_refused_before_the_signature_is_verified() {
    let key = bare_key(&*subject(JwsAlgorithm::EdDSA).await);
    let jwks = JwkSet {
        keys: vec![key.clone().with_kid(KID)],
    };

    // RFC 7797: `b64` says whether the payload is base64url-encoded. Only a payload that is can be read here.
    for b64 in ["false", "null", r#""true""#, "1"] {
        let jwt = unsigned(&format!(r#"{{"alg":"EdDSA","kid":"{KID}","b64":{b64}}}"#));
        let verifier = Permissive::default();
        for refused in [
            decode::<Value>(&jwt, &key, ALL, &verifier),
            decode_with_jwks::<Value>(&jwt, &jwks, ALL, &verifier),
        ] {
            let error = error(refused);
            assert!(error.contains("unencoded payloads"), "{b64}: {error}");
        }
        assert_eq!(verifier.count(), 0, "{b64}");
    }

    let jwt = unsigned(&format!(r#"{{"alg":"EdDSA","kid":"{KID}","b64":true}}"#));
    assert!(decode::<Value>(&jwt, &key, ALL, &Permissive::default()).is_ok());
}

#[tokio::test]
async fn the_signature_is_verified_before_the_payload_is_read() {
    let key = bare_key(&*subject(JwsAlgorithm::EdDSA).await);
    // Not signed, with a payload that is no JSON object.
    let jwt = [
        URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"EdDSA","kid":"{KID}"}}"#)),
        URL_SAFE_NO_PAD.encode("[1]"),
        URL_SAFE_NO_PAD.encode([0u8; 64]),
    ]
    .join(".");

    let error = error(decode::<Value>(&jwt, &key, ALL, &DefaultVerifier));
    assert!(error.contains("signature verification failed"), "{error}");
}

#[tokio::test]
async fn a_key_the_header_carries_is_not_verified_with_where_the_key_comes_from_elsewhere() {
    let subject = subject(JwsAlgorithm::EdDSA).await;
    let key = bare_key(&subject);
    let jwks = JwkSet {
        keys: vec![key.clone().with_kid(KID)],
    };
    let other = subject_of_another_key().await;
    // The key of another subject by value, and where a certificate chain and a JWK Set of an attacker would be.
    let header = format!(
        r#"{{"alg":"EdDSA","kid":"{KID}","jwk":{},"x5c":["MIIB"],"jku":"https://attacker.example/jwks.json","x5u":"https://attacker.example/chain.pem"}}"#,
        serde_json::to_string(&bare_key(&other)).unwrap()
    );

    // Signed with the key the `kid` names, the JWT is verified with it whatever else the header carries.
    let jwt = subject.sign_text(&header, "{}").await.unwrap();
    assert!(
        Validator::Subject(subject.clone())
            .decode::<Value>(jwt.clone(), ALL)
            .await
            .is_ok()
    );
    assert!(decode::<Value>(&jwt, &key, ALL, &DefaultVerifier).is_ok());
    assert!(decode_with_jwks::<Value>(&jwt, &jwks, ALL, &DefaultVerifier).is_ok());

    // Signed with the key the header carries, it is not.
    let jwt = other.sign_text(&header, "{}").await.unwrap();
    for refused in [
        Validator::Subject(subject.clone())
            .decode::<Value>(jwt.clone(), ALL)
            .await,
        decode::<Value>(&jwt, &key, ALL, &DefaultVerifier),
        decode_with_jwks::<Value>(&jwt, &jwks, ALL, &DefaultVerifier),
    ] {
        let error = error(refused);
        assert!(error.contains("signature verification failed"), "{error}");
    }

    // The header is read all the same: a `jwk` that is no JWK makes it malformed.
    for jwk in ["{}", r#"{"kty":7}"#, r#"{"kty":"OKP","key_ops":"verify"}"#] {
        let jwt = unsigned(&format!(r#"{{"alg":"EdDSA","kid":"{KID}","jwk":{jwk}}}"#));
        let verifier = Permissive::default();
        for refused in [
            decode::<Value>(&jwt, &key, ALL, &verifier),
            decode_with_jwks::<Value>(&jwt, &jwks, ALL, &verifier),
        ] {
            let error = error(refused);
            assert!(error.contains("invalid JWS protected header"), "{jwk}: {error}");
        }
        assert_eq!(verifier.count(), 0, "{jwk}");
    }
    let jwt = unsigned(&format!(r#"{{"alg":"EdDSA","kid":"{KID}","jwk":null}}"#));
    assert!(decode::<Value>(&jwt, &key, ALL, &Permissive::default()).is_ok());
}

// The verifier.

#[tokio::test]
async fn a_signature_is_verified_by_the_verifier_that_is_given() {
    let subject = subject(JwsAlgorithm::EdDSA).await;
    let key = bare_key(&subject);
    let with_kid = encode(
        subject.clone(),
        JwsHeader::new(JwsAlgorithm::EdDSA),
        json!({}),
        "did:test",
    )
    .await
    .unwrap();
    let with_jwk = encode_with_jwk(
        subject.clone(),
        JwsHeader::new(JwsAlgorithm::EdDSA),
        json!({}),
        "did:test",
    )
    .await
    .unwrap();
    let jwks = JwkSet {
        keys: vec![key.clone().with_kid(KID)],
    };

    let verifier = CountingVerifier::default();
    assert!(decode::<Value>(&with_kid, &key, ALL, &verifier).is_ok());
    assert_eq!(verifier.count(), 1);
    assert!(decode_with_jwks::<Value>(&with_kid, &jwks, ALL, &verifier).is_ok());
    assert_eq!(verifier.count(), 2);
    assert!(decode_with_jwk::<Value>(&with_jwk, ALL, &verifier).is_ok());
    assert_eq!(verifier.count(), 3);

    // A validator verifies with the verifier of its subject or verifier.
    let another = KeyStoreSubject::new("did:test:456", "key-1", JwsAlgorithm::EdDSA)
        .await
        .unwrap();
    let with_its_own = Arc::new(WithVerifier::new(another.knowing(&subject)));
    assert!(
        Validator::Subject(with_its_own.clone())
            .decode::<Value>(with_kid.clone(), ALL)
            .await
            .is_ok()
    );
    assert_eq!(with_its_own.verifier.count(), 1);
    assert!(
        Validator::Verifier(with_its_own.clone())
            .decode::<Value>(with_kid, ALL)
            .await
            .is_ok()
    );
    assert_eq!(with_its_own.verifier.count(), 2);
}

#[tokio::test]
async fn a_signature_the_verifier_refuses_is_refused() {
    /// Verifies nothing.
    struct Refusing;
    impl JwsVerifier for Refusing {
        fn verify(
            &self,
            algorithm: JwsAlgorithm,
            _: &[u8],
            _: &[u8],
            _: &Jwk,
        ) -> std::result::Result<(), VerificationError> {
            Err(VerificationError::UnsupportedAlgorithm(algorithm))
        }
    }
    let subject = subject(JwsAlgorithm::EdDSA).await;

    for (path, result) in on_every_path(&subject, "", "{}", ALL).await {
        assert!(result.is_ok(), "{path}");
    }
    let jwt = encode(
        subject.clone(),
        JwsHeader::new(JwsAlgorithm::EdDSA),
        json!({}),
        "did:test",
    )
    .await
    .unwrap();
    let error = error(decode::<Value>(&jwt, &bare_key(&subject), ALL, &Refusing));
    assert!(error.contains("EdDSA is not supported"), "{error}");
}

// A JWT that names its key by `jwk`.

/// Signs as `subject` does and has its public key with more members than the type of the key has.
struct WithALabelledKey<S> {
    subject: S,
    algorithm: JwsAlgorithm,
}

impl WithALabelledKey<TestSubject> {
    fn new() -> Arc<Self> {
        Arc::new(WithALabelledKey {
            subject: TestSubject::new("did:test:123".to_string(), "key_id".to_string()).unwrap(),
            algorithm: JwsAlgorithm::EdDSA,
        })
    }
}

#[async_trait::async_trait]
impl<S: Sign> Sign for WithALabelledKey<S> {
    async fn key_id(&self, subject_syntax_type: &str, algorithm: JwsAlgorithm) -> Option<String> {
        self.subject.key_id(subject_syntax_type, algorithm).await
    }

    async fn sign(&self, message: &str, subject_syntax_type: &str, algorithm: JwsAlgorithm) -> Result<Vec<u8>> {
        self.subject.sign(message, subject_syntax_type, algorithm).await
    }

    fn external_signer(&self) -> Option<Arc<dyn crate::authentication::sign::ExternalSign>> {
        None
    }
}

#[async_trait::async_trait]
impl<S: Verify> Verify for WithALabelledKey<S> {
    async fn public_key(&self, kid: &str) -> Result<Jwk> {
        let key = self.subject.public_key(kid).await?;
        Ok(key
            .with_kid(kid)
            .with_alg(self.algorithm.as_str())
            .with_key_use("sig")
            .with_key_ops(["verify"]))
    }
}

#[tokio::test]
async fn encode_with_jwk_names_the_key_by_value_with_the_members_of_its_type_only() {
    let claims = json!({ "aud": "https://issuer.example", "iat": 1593436422 });
    let subject = WithALabelledKey::new();
    let labelled = subject.public_key("key_id").await.unwrap();
    assert_eq!(labelled.kid(), Some("key_id"));
    let encoded = encode_with_jwk(subject, JwsHeader::new(JwsAlgorithm::EdDSA), claims.clone(), "did:test")
        .await
        .unwrap();

    // "jwk: ... It MUST NOT be present if kid is present" (OpenID4VCI 1.0, Appendix F.1).
    let header = decode_header(&encoded).unwrap();
    assert!(!header.has("kid"));
    let canonical = json!({
        "kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(labelled.ed25519_public_bytes().unwrap())
    });
    assert_eq!(header.get("jwk"), Some(&canonical));

    // The signature verifies with the key the header carries.
    let from_header: Jwk = serde_json::from_value(canonical).unwrap();
    let decoded: Value = decode(&encoded, &from_header, &[JwsAlgorithm::EdDSA], &DefaultVerifier).unwrap();
    assert_eq!(decoded, claims);
}

/// A JWT `subject` signs over a header with `jwk` as its `jwk` and `header_suffix` after it.
async fn signed_with_jwk(subject: &KeyStoreSubject, jwk: &Value, header_suffix: &str) -> String {
    let header = format!(r#"{{"alg":"{}","jwk":{jwk}{header_suffix}}}"#, subject.algorithm());
    subject.sign_text(&header, r#"{"iat":1593436422}"#).await.unwrap()
}

#[tokio::test]
async fn decode_with_jwk_verifies_with_the_key_in_the_header_and_returns_it_in_one_form() {
    for algorithm in JWK_ALGORITHMS {
        let subject = subject(algorithm).await;
        let canonical = bare_key(&subject);
        let canonical_json = serde_json::to_value(&canonical).unwrap();
        let members: Vec<&String> = canonical_json.as_object().unwrap().keys().collect();
        assert_eq!(members.len(), if algorithm == JwsAlgorithm::ES256 { 4 } else { 3 });

        // What the sender adds to the key is neither acted on nor returned. The `alg` of an `AKP` key is a member of
        // its type, so not among these: `decode_with_jwk_refuses_an_akp_key_of_another_algorithm_than_the_header`.
        let mut every_addition = vec![
            json!({}),
            json!({ "kid": "did:example:someone-else#key-1" }),
            json!({ "use": "sig", "alg": algorithm.as_str(), "key_ops": ["verify"] }),
            json!({ "use": "enc" }),
            json!({ "key_ops": ["encrypt"] }),
            json!({ "x5c": ["MIIB"], "x5u": "https://attacker.example/chain.pem" }),
            json!({ "x5t": "dGh1bWJwcmludA", "x5t#S256": "dGh1bWJwcmludA" }),
            json!({ "a_member_of_its_own": { "is": "there" } }),
            // The members of another key type.
            json!({ "n": "AQAB", "e": "AQAB" }),
        ];
        if canonical.kty() == "AKP" {
            every_addition.push(json!({ "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" }));
        } else {
            every_addition.push(json!({ "alg": "RS256" }));
            every_addition.push(json!({ "alg": "ML-DSA-65", "pub": "AAAA" }));
        }
        for additions in every_addition {
            let mut jwk = canonical_json.clone();
            jwk.as_object_mut()
                .unwrap()
                .extend(additions.as_object().unwrap().clone());
            let jwt = signed_with_jwk(&subject, &jwk, "").await;

            let (claims, key): (Value, Jwk) = decode_with_jwk(&jwt, &[algorithm], &DefaultVerifier)
                .unwrap_or_else(|error| panic!("{additions}: {error}"));
            assert_eq!(claims, json!({ "iat": 1593436422 }));
            assert_eq!(key, canonical, "{additions}");
            assert_eq!(serde_json::to_value(&key).unwrap(), canonical_json, "{additions}");
        }
    }
}

#[tokio::test]
async fn decode_with_jwk_refuses_a_kid_next_to_the_jwk() {
    for algorithm in [JwsAlgorithm::EdDSA, JwsAlgorithm::MlDsa65] {
        let subject = subject(algorithm).await;
        let jwk = serde_json::to_value(bare_key(&subject)).unwrap();

        // The control, and the same JWT with a `kid`: each is signed correctly.
        let without_kid = signed_with_jwk(&subject, &jwk, "").await;
        assert!(decode_with_jwk::<Value>(&without_kid, ALL, &DefaultVerifier).is_ok());

        // "jwk: ... It MUST NOT be present if kid is present" (OpenID4VCI 1.0, Appendix F.1).
        for kid in [r#""did:test:123#key-1""#, r#""""#, "null"] {
            let with_kid = signed_with_jwk(&subject, &jwk, &format!(r#","kid":{kid}"#)).await;
            assert_eq!(
                error(decode_with_jwk::<Value>(&with_kid, ALL, &DefaultVerifier)),
                "A JWT that names its key by `jwk` must not have a `kid`.",
                "{algorithm}, {kid}"
            );
        }
    }
}

#[tokio::test]
async fn decode_with_jwk_refuses_a_header_without_a_key() {
    let subject = subject(JwsAlgorithm::EdDSA).await;

    for header in [r#"{"alg":"EdDSA"}"#, r#"{"alg":"EdDSA","jwk":null}"#] {
        let jwt = subject.sign_text(header, "{}").await.unwrap();
        assert_eq!(
            error(decode_with_jwk::<Value>(&jwt, ALL, &DefaultVerifier)),
            "No `jwk` found in the header.",
            "{header}"
        );
    }
}

#[tokio::test]
async fn decode_with_jwk_refuses_a_key_with_a_private_member() {
    // "The priv parameter contains private information and MUST NOT be present in public keys" (RFC 9964, Section 3):
    // the seed of an `AKP` key, as `d` is the private key of an `OKP` key.
    for algorithm in [JwsAlgorithm::EdDSA, JwsAlgorithm::MlDsa44] {
        let subject = subject(algorithm).await;
        let public = serde_json::to_value(bare_key(&subject)).unwrap();
        let control = signed_with_jwk(&subject, &public, "").await;
        assert!(decode_with_jwk::<Value>(&control, ALL, &DefaultVerifier).is_ok());

        // Whatever the value: the key is handed on, and a private member has no place in it.
        for member in ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"] {
            for value in [
                json!("c2VjcmV0"),
                json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
                Value::Null,
            ] {
                let mut jwk = public.clone();
                jwk[member] = value;
                let jwt = signed_with_jwk(&subject, &jwk, "").await;

                assert_eq!(
                    error(decode_with_jwk::<Value>(&jwt, ALL, &DefaultVerifier)),
                    "The `jwk` in the header holds a private key.",
                    "{algorithm}, {member}"
                );
            }
        }
    }
}

#[tokio::test]
async fn decode_with_jwk_refuses_a_jwt_that_another_key_signed() {
    let subject = subject(JwsAlgorithm::EdDSA).await;
    let another = subject_of_another_key().await;
    let another_key = serde_json::to_value(bare_key(&another)).unwrap();

    // Signed correctly by `subject`, over a header that carries the key of another.
    let jwt = signed_with_jwk(&subject, &another_key, "").await;

    let error = error(decode_with_jwk::<Value>(&jwt, ALL, &DefaultVerifier));
    assert!(error.contains("signature verification failed"), "{error}");
}

async fn subject_of_another_key() -> Arc<KeyStoreSubject> {
    Arc::new(
        KeyStoreSubject::new("did:test:456", "key-1", JwsAlgorithm::EdDSA)
            .await
            .unwrap(),
    )
}

#[tokio::test]
async fn decode_with_jwk_refuses_a_key_that_is_not_one_of_the_algorithm() {
    let ed25519 = subject(JwsAlgorithm::EdDSA).await;
    let p256 = subject(JwsAlgorithm::ES256).await;
    let ed25519_key = serde_json::to_value(bare_key(&ed25519)).unwrap();
    let p256_key = serde_json::to_value(bare_key(&p256)).unwrap();
    let refused = async |subject: &KeyStoreSubject, jwk: Value| {
        let jwt = signed_with_jwk(subject, &jwk, "").await;
        error(decode_with_jwk::<Value>(&jwt, ALL, &DefaultVerifier))
    };

    // A key of the other type.
    assert_eq!(
        refused(&ed25519, p256_key.clone()).await,
        "The `jwk` in the header is not a key EdDSA signs with"
    );
    assert_eq!(
        refused(&p256, ed25519_key.clone()).await,
        "The `jwk` in the header is not a key ES256 signs with"
    );

    // Bytes that are no point of the curve, and a key of another length.
    for x in [URL_SAFE_NO_PAD.encode([7u8; 32]), URL_SAFE_NO_PAD.encode([1u8; 31])] {
        let mut jwk = ed25519_key.clone();
        jwk["x"] = json!(x);
        assert_eq!(
            refused(&ed25519, jwk).await,
            "The `jwk` in the header is not a key EdDSA signs with"
        );
    }

    // A P-256 point with one byte moved from `x` to `y`: the same 64 bytes when joined.
    let coordinate = |name: &str| URL_SAFE_NO_PAD.decode(p256_key[name].as_str().unwrap()).unwrap();
    let (x, y) = (coordinate("x"), coordinate("y"));
    let mut uneven = p256_key.clone();
    uneven["x"] = json!(URL_SAFE_NO_PAD.encode(&x[..31]));
    uneven["y"] = json!(URL_SAFE_NO_PAD.encode([&x[31..], &y[..]].concat()));
    assert_eq!(
        refused(&p256, uneven).await,
        "The `jwk` in the header is not a key ES256 signs with"
    );

    // A member of the wrong type.
    let mut mistyped = ed25519_key.clone();
    mistyped["x"] = json!(1);
    assert_eq!(
        refused(&ed25519, mistyped).await,
        "The `jwk` in the header is not a key EdDSA signs with"
    );
}

// A JWT that names an ML-DSA key by `jwk`: an `AKP` key (RFC 9964).

/// The length of the public key of an ML-DSA parameter set (RFC 9964, Table 1; FIPS 204, Table 2).
fn ml_dsa_public_key_len(algorithm: JwsAlgorithm) -> usize {
    match algorithm {
        JwsAlgorithm::MlDsa44 => 1312,
        JwsAlgorithm::MlDsa65 => 1952,
        JwsAlgorithm::MlDsa87 => 2592,
        other => panic!("{other} is not ML-DSA"),
    }
}

/// The example of RFC 9964, Appendix A.1 for `algorithm` (Figures 3, 4 and 5), as it is there but for its folded
/// lines, which are joined.
fn rfc9964_example(algorithm: JwsAlgorithm) -> Value {
    let example = match algorithm {
        JwsAlgorithm::MlDsa44 => include_str!("../../tests/examples/rfc9964_ml_dsa_44.json"),
        JwsAlgorithm::MlDsa65 => include_str!("../../tests/examples/rfc9964_ml_dsa_65.json"),
        JwsAlgorithm::MlDsa87 => include_str!("../../tests/examples/rfc9964_ml_dsa_87.json"),
        other => panic!("{other} is not ML-DSA"),
    };
    serde_json::from_str(example).unwrap()
}

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// The refusal of a JWT `subject` signs correctly over a header with `jwk` as its `jwk`. The verifier takes every
/// signature for valid, so the JWT is refused for its key, and the verifier is not asked.
async fn refusal_of_the_key(subject: &KeyStoreSubject, jwk: &Value) -> String {
    let jwt = signed_with_jwk(subject, jwk, "").await;
    let verifier = Permissive::default();
    let error = decode_with_jwk::<Value>(&jwt, ALL, &verifier)
        .err()
        .unwrap_or_else(|| panic!("a JWT with the key {jwk} is taken"))
        .to_string();
    assert_eq!(verifier.count(), 0, "{jwk}");
    error
}

#[test]
fn public_jwk_of_an_ml_dsa_key() {
    for algorithm in ML_DSA {
        let example = rfc9964_example(algorithm);
        let public_key = from_hex(example["raw_public_key"].as_str().unwrap());
        assert_eq!(public_key.len(), ml_dsa_public_key_len(algorithm));

        let jwk = public_jwk(&public_key, algorithm).unwrap();

        // The key of the example without its `kid` and its `priv`.
        assert_eq!(
            serde_json::to_value(&jwk).unwrap(),
            json!({ "kty": "AKP", "alg": algorithm.as_str(), "pub": example["jwk"]["pub"] })
        );
        // "See the kid values in the JWK and COSE Key examples in Appendix A for examples of AKP thumbprints"
        // (RFC 9964, Section 6).
        assert_eq!(
            jwk.thumbprint_sha256().unwrap(),
            example["jwk"]["kid"].as_str().unwrap()
        );

        // The JWS of the example verifies with it, and no other signing input does.
        let (signing_input, signature) = example["jws"].as_str().unwrap().rsplit_once('.').unwrap();
        let signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
        assert_eq!(signature, from_hex(example["raw_signature"].as_str().unwrap()));
        let verify =
            |signing_input: &str| DefaultVerifier.verify(algorithm, signing_input.as_bytes(), &signature, &jwk);
        assert!(verify(signing_input).is_ok(), "{algorithm}");
        assert!(verify(&signing_input.replace('.', ".e")).is_err(), "{algorithm}");
    }
}

#[test]
fn public_jwk_refuses_an_ml_dsa_key_of_another_length_than_its_parameter_set_has() {
    for algorithm in ML_DSA {
        let length = ml_dsa_public_key_len(algorithm);
        assert!(public_jwk(&vec![0x5a; length], algorithm).is_ok());

        // One byte short, one byte long, the lengths of the other parameter sets, and of other keys.
        let other_sets = ML_DSA.into_iter().filter(|other| *other != algorithm);
        let lengths = [length - 1, length + 1, 0, 32, 65, 2 * length]
            .into_iter()
            .chain(other_sets.map(ml_dsa_public_key_len));
        for other_length in lengths {
            let error = public_jwk(&vec![0x5a; other_length], algorithm).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("A public key of {other_length} bytes is not one {algorithm} signs with")
            );
        }
    }
}

#[tokio::test]
async fn a_jwt_signed_with_ml_dsa_names_its_key_by_jwk_as_an_akp_key() {
    for algorithm in ML_DSA {
        let subject = subject(algorithm).await;
        let claims = json!({ "aud": "https://issuer.example", "iat": 1593436422 });
        let header = JwsHeader::new(algorithm).with_typ("openid4vci-proof+jwt");
        let jwt = encode_with_jwk(subject.clone(), header, claims.clone(), "did:test")
            .await
            .unwrap();

        // The header has the key with `kty`, `alg` and `pub` (RFC 9964, Section 3), and no `kid`.
        let header = decode_header(&jwt).unwrap();
        assert!(!header.has("kid"));
        assert_eq!(header.alg(), algorithm.as_str());
        let public_key = URL_SAFE_NO_PAD.decode(subject.public_jwk().pub_key().unwrap()).unwrap();
        assert_eq!(public_key.len(), ml_dsa_public_key_len(algorithm));
        let canonical = json!({ "kty": "AKP", "alg": algorithm.as_str(), "pub": URL_SAFE_NO_PAD.encode(&public_key) });
        assert_eq!(header.get("jwk"), Some(&canonical));

        let verifier = CountingVerifier::default();
        let (decoded, key): (Value, Jwk) = decode_with_jwk(&jwt, &[algorithm], &verifier).unwrap();
        assert_eq!(decoded, claims);
        assert_eq!(verifier.count(), 1);
        assert_eq!(serde_json::to_value(&key).unwrap(), canonical);
        // The thumbprint of the key the subject holds (RFC 9964, Section 6: `alg`, `kty`, `pub`).
        assert_eq!(
            key.thumbprint_sha256().unwrap(),
            subject.public_jwk().thumbprint_sha256().unwrap()
        );
        // The returned key is one a JWT is verified with.
        let again: Value = decode(&jwt, &key, &[algorithm], &DefaultVerifier).unwrap();
        assert_eq!(again, claims);

        // Signed with an algorithm the caller does not accept, the other parameter sets among them.
        let others: Vec<JwsAlgorithm> = ALL.iter().copied().filter(|other| *other != algorithm).collect();
        let verifier = Permissive::default();
        assert_eq!(
            error(decode_with_jwk::<Value>(&jwt, &others, &verifier)),
            format!("A JWT signed with {algorithm} is not accepted here.")
        );
        assert_eq!(
            error(decode_with_jwk::<Value>(&jwt, &[], &verifier)),
            format!("A JWT signed with {algorithm} is not accepted here.")
        );
        assert_eq!(verifier.count(), 0);
    }
}

/// A subject whose public key has more members than its type has.
#[tokio::test]
async fn encode_with_jwk_names_an_akp_key_with_the_members_of_its_type_only() {
    for algorithm in ML_DSA {
        let key_store_subject = KeyStoreSubject::new("did:test:123", "key-1", algorithm).await.unwrap();
        let bare = serde_json::to_value(bare_key(&key_store_subject)).unwrap();
        let subject = Arc::new(WithALabelledKey {
            subject: key_store_subject,
            algorithm,
        });
        let labelled = subject.public_key(KID).await.unwrap();
        assert_eq!(labelled.kid(), Some(KID));
        assert_eq!(labelled.key_use(), Some("sig"));

        let jwt = encode_with_jwk(subject, JwsHeader::new(algorithm), json!({}), "did:test")
            .await
            .unwrap();

        assert_eq!(decode_header(&jwt).unwrap().get("jwk"), Some(&bare));
        assert!(decode_with_jwk::<Value>(&jwt, &[algorithm], &DefaultVerifier).is_ok());
    }
}

#[tokio::test]
async fn encode_with_jwk_refuses_a_key_that_is_not_one_of_the_algorithm_of_the_header() {
    let refusal = async |key_of: JwsAlgorithm, header: JwsAlgorithm| {
        encode_with_jwk(subject(key_of).await, JwsHeader::new(header), json!({}), "did:test")
            .await
            .unwrap_err()
            .to_string()
    };

    // An `AKP` key is a key of one parameter set.
    for key_of in ML_DSA {
        for header in JWK_ALGORITHMS.into_iter().filter(|header| *header != key_of) {
            assert_eq!(
                refusal(key_of, header).await,
                format!("The key is not a key {header} signs with"),
                "{key_of}"
            );
        }
    }
    for header in ML_DSA {
        for key_of in [JwsAlgorithm::EdDSA, JwsAlgorithm::ES256] {
            assert_eq!(
                refusal(key_of, header).await,
                format!("The key is not a key {header} signs with"),
                "{key_of}"
            );
        }
    }
    // An algorithm whose key has no `jwk` form here.
    assert_eq!(
        refusal(JwsAlgorithm::EdDSA, JwsAlgorithm::RS256).await,
        "Unsupported algorithm RS256"
    );
}

/// "The alg JSON Web Key (JWK) parameter ... is REQUIRED for all AKP keys" (RFC 9964, Section 3), and it names the
/// one parameter set the key is of.
#[tokio::test]
async fn decode_with_jwk_refuses_an_akp_key_of_another_algorithm_than_the_header() {
    for algorithm in ML_DSA {
        let subject = subject(algorithm).await;
        let key = serde_json::to_value(bare_key(&subject)).unwrap();
        let not_of_the_algorithm = format!("The `jwk` in the header is not a key {algorithm} signs with");

        // The key is the one that signed and its `pub` is of the length the header's algorithm has: only the `alg`
        // differs. The other parameter sets, other algorithms, and what is no name of an algorithm.
        let other_sets = ML_DSA.into_iter().filter(|other| *other != algorithm);
        let other_names = other_sets.map(|other| json!(other.as_str())).chain([
            json!("EdDSA"),
            json!("ES256"),
            json!(algorithm.as_str().to_lowercase()),
            json!(format!("{algorithm} ")),
            json!(""),
            Value::Null,
            json!(65),
            json!([algorithm.as_str()]),
        ]);
        for alg in other_names {
            let mut jwk = key.clone();
            jwk["alg"] = alg.clone();
            assert_eq!(refusal_of_the_key(&subject, &jwk).await, not_of_the_algorithm, "{alg}");
        }

        // No `alg` at all.
        let mut without_alg = key.clone();
        without_alg.as_object_mut().unwrap().remove("alg");
        assert_eq!(refusal_of_the_key(&subject, &without_alg).await, not_of_the_algorithm);

        // The key of another parameter set as it is, `alg` and `pub`.
        for other in ML_DSA.into_iter().filter(|other| *other != algorithm) {
            let another = KeyStoreSubject::new("did:test:456", "key-1", other).await.unwrap();
            let key_of_another_set = serde_json::to_value(bare_key(&another)).unwrap();
            assert_eq!(
                refusal_of_the_key(&subject, &key_of_another_set).await,
                not_of_the_algorithm,
                "{other}"
            );
        }
    }
}

/// "The size of pub ... for each of these algorithms is defined in Table 2 of US NIST [FIPS-204]" (RFC 9964,
/// Section 5): 1312, 1952 and 2592 bytes.
#[tokio::test]
async fn decode_with_jwk_refuses_an_akp_key_whose_pub_is_not_a_public_key_of_the_algorithm() {
    for algorithm in ML_DSA {
        let subject = subject(algorithm).await;
        let key = serde_json::to_value(bare_key(&subject)).unwrap();
        let public_key = URL_SAFE_NO_PAD.decode(key["pub"].as_str().unwrap()).unwrap();
        let length = ml_dsa_public_key_len(algorithm);
        assert_eq!(public_key.len(), length);
        let not_of_the_algorithm = format!("The `jwk` in the header is not a key {algorithm} signs with");
        let with_pub = |public_key: Value| {
            let mut jwk = key.clone();
            jwk["pub"] = public_key;
            jwk
        };

        // Another length, under the `alg` of the header: a byte short, a byte long, nothing, the length of another
        // key type and of the other parameter sets.
        let other_sets = ML_DSA.into_iter().filter(|other| *other != algorithm);
        let other_lengths = [length - 1, length + 1, 0, 32, 2 * length]
            .into_iter()
            .chain(other_sets.map(ml_dsa_public_key_len));
        for other_length in other_lengths {
            let other_key: Vec<u8> = public_key.iter().copied().cycle().take(other_length).collect();
            let jwk = with_pub(json!(URL_SAFE_NO_PAD.encode(other_key)));
            assert_eq!(
                refusal_of_the_key(&subject, &jwk).await,
                not_of_the_algorithm,
                "{other_length} bytes"
            );
        }

        // Not base64url without padding (RFC 7515, Section 2), or no text.
        let text = key["pub"].as_str().unwrap();
        for not_base64url in [
            json!(format!("{text}=")),
            json!(format!("{text}==")),
            json!(format!("{text} ")),
            json!(format!("{text}\n")),
            json!(base64::engine::general_purpose::STANDARD.encode(vec![0xff; length])),
            json!(public_key),
            Value::Null,
            json!(1),
        ] {
            assert_eq!(
                refusal_of_the_key(&subject, &with_pub(not_base64url)).await,
                not_of_the_algorithm
            );
        }
        let mut without_pub = key.clone();
        without_pub.as_object_mut().unwrap().remove("pub");
        assert_eq!(refusal_of_the_key(&subject, &without_pub).await, not_of_the_algorithm);

        // The same bytes in another text: the last character has bits that are not part of the key. A key of 2592
        // bytes fills its last character.
        if !length.is_multiple_of(3) {
            const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let last = text.bytes().last().unwrap();
            let next = ALPHABET[ALPHABET.iter().position(|character| *character == last).unwrap() + 1];
            let other_text = format!("{}{}", &text[..text.len() - 1], next as char);
            assert_eq!(
                base64::engine::general_purpose::GeneralPurpose::new(
                    &base64::alphabet::URL_SAFE,
                    base64::engine::general_purpose::NO_PAD.with_decode_allow_trailing_bits(true)
                )
                .decode(&other_text)
                .unwrap(),
                public_key
            );
            assert_eq!(
                refusal_of_the_key(&subject, &with_pub(json!(other_text))).await,
                not_of_the_algorithm
            );
        }
    }
}

#[tokio::test]
async fn decode_with_jwk_refuses_a_key_of_another_type_than_the_algorithm_of_the_header_signs_with() {
    let ed25519 = subject(JwsAlgorithm::EdDSA).await;
    let p256 = subject(JwsAlgorithm::ES256).await;
    let ed25519_key = serde_json::to_value(bare_key(&ed25519)).unwrap();
    let p256_key = serde_json::to_value(bare_key(&p256)).unwrap();

    for algorithm in ML_DSA {
        let ml_dsa = subject(algorithm).await;
        let akp_key = serde_json::to_value(bare_key(&ml_dsa)).unwrap();

        // An `AKP` key under EdDSA and ES256.
        for classical in [&ed25519, &p256] {
            assert_eq!(
                refusal_of_the_key(classical, &akp_key).await,
                format!(
                    "The `jwk` in the header is not a key {} signs with",
                    classical.algorithm()
                )
            );
        }

        // An `OKP` and an `EC` key under ML-DSA, also with the `alg` an `AKP` key would have.
        let not_of_the_algorithm = format!("The `jwk` in the header is not a key {algorithm} signs with");
        for classical_key in [&ed25519_key, &p256_key] {
            assert_eq!(refusal_of_the_key(&ml_dsa, classical_key).await, not_of_the_algorithm);
            let mut named = classical_key.clone();
            named["alg"] = json!(algorithm.as_str());
            assert_eq!(refusal_of_the_key(&ml_dsa, &named).await, not_of_the_algorithm);
        }

        // The members of an `AKP` key under another `kty`, or under none.
        for kty in [
            json!("OKP"),
            json!("EC"),
            json!("RSA"),
            json!("akp"),
            json!("AKP "),
            json!(""),
        ] {
            let mut jwk = akp_key.clone();
            jwk["kty"] = kty.clone();
            assert_eq!(refusal_of_the_key(&ml_dsa, &jwk).await, not_of_the_algorithm, "{kty}");
        }
        // With the members of an `OKP` key next to them, which the key then is.
        let mut both = ed25519_key.clone();
        both["alg"] = akp_key["alg"].clone();
        both["pub"] = akp_key["pub"].clone();
        assert_eq!(refusal_of_the_key(&ml_dsa, &both).await, not_of_the_algorithm);
        let mut without_kty = akp_key.clone();
        without_kty.as_object_mut().unwrap().remove("kty");
        assert_eq!(refusal_of_the_key(&ml_dsa, &without_kty).await, not_of_the_algorithm);
    }
}

#[tokio::test]
async fn decode_with_jwk_refuses_an_ml_dsa_jwt_that_is_tampered_with_or_that_another_key_signed() {
    for algorithm in ML_DSA {
        let subject = subject(algorithm).await;
        let key = serde_json::to_value(bare_key(&subject)).unwrap();
        let jwt = signed_with_jwk(&subject, &key, "").await;
        assert!(decode_with_jwk::<Value>(&jwt, ALL, &DefaultVerifier).is_ok());
        let refused = |jwt: String| {
            let error = error(decode_with_jwk::<Value>(&jwt, ALL, &DefaultVerifier));
            assert!(error.contains("signature verification failed"), "{algorithm}: {error}");
        };
        let [header, payload, signature]: [&str; 3] = jwt.split('.').collect::<Vec<_>>().try_into().unwrap();

        // Another payload, and another header that names the same key.
        let other_payload = URL_SAFE_NO_PAD.encode(r#"{"iat":1593436423}"#);
        refused([header, &other_payload, signature].join("."));
        let other_header = URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"{algorithm}","typ":"JWT","jwk":{key}}}"#));
        refused([&other_header, payload, signature].join("."));

        // A signature with one bit flipped, at its start and at its end.
        let signature_bytes = URL_SAFE_NO_PAD.decode(signature).unwrap();
        for at in [0, signature_bytes.len() - 1] {
            let mut tampered = signature_bytes.clone();
            tampered[at] ^= 0x01;
            refused([header, payload, &URL_SAFE_NO_PAD.encode(tampered)].join("."));
        }

        // Signed correctly by `subject`, over a header that carries the key of another subject of the algorithm.
        let another = KeyStoreSubject::new("did:test:456", "key-1", algorithm).await.unwrap();
        let another_key = serde_json::to_value(bare_key(&another)).unwrap();
        refused(signed_with_jwk(&subject, &another_key, "").await);
    }
}

/// The keys of RFC 9964, Appendix A.1 in a `jwk` header: the example has the private key, which is refused, and its
/// public key gives the key with the thumbprint the example names it by.
#[test]
fn decode_with_jwk_gives_the_public_key_of_rfc9964_and_refuses_the_key_with_its_seed() {
    for algorithm in ML_DSA {
        let example = rfc9964_example(algorithm);
        let private_key = &example["jwk"];
        assert_eq!(private_key["priv"], "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        let jwt_naming = |jwk: &Value| unsigned(&format!(r#"{{"alg":"{algorithm}","jwk":{jwk}}}"#));
        let verifier = Permissive::default();

        assert_eq!(
            error(decode_with_jwk::<Value>(&jwt_naming(private_key), ALL, &verifier)),
            "The `jwk` in the header holds a private key."
        );
        assert_eq!(verifier.count(), 0);

        let mut public_key = private_key.clone();
        public_key.as_object_mut().unwrap().remove("priv");
        let (_, key): (Value, Jwk) = decode_with_jwk(&jwt_naming(&public_key), ALL, &verifier).unwrap();
        assert_eq!(
            serde_json::to_value(&key).unwrap(),
            json!({ "kty": "AKP", "alg": algorithm.as_str(), "pub": private_key["pub"] })
        );
        assert_eq!(key.thumbprint_sha256().unwrap(), private_key["kid"].as_str().unwrap());
    }
}

// A JWT verified with a key of a JWK Set.

/// A JWT `subject` signs with these header members after its `alg`, written as JSON members.
async fn signed_for_jwks(subject: &KeyStoreSubject, header_members: &str, claims: &Value) -> String {
    let header = format!(r#"{{"alg":"{}"{header_members}}}"#, subject.algorithm());
    subject.sign_text(&header, &claims.to_string()).await.unwrap()
}

fn decode_with<T: DeserializeOwned>(jwt: &str, keys: Vec<Jwk>) -> Result<T> {
    decode_with_jwks(jwt, &JwkSet { keys }, ALL, &DefaultVerifier)
}

#[tokio::test]
async fn decode_with_jwks_verifies_with_the_key_the_kid_names() {
    let claims = json!({ "client_id": "openid_federation:https://verifier.example" });
    let subject = subject(JwsAlgorithm::EdDSA).await;
    let other = bare_key(&*subject_of_another_key().await);
    let jwt = signed_for_jwks(&subject, r#","kid":"signing""#, &claims).await;

    let keys = vec![other.with_kid("other"), bare_key(&subject).with_kid("signing")];
    assert_eq!(decode_with::<Value>(&jwt, keys).unwrap(), claims);
}

#[tokio::test]
async fn decode_with_jwks_refuses_a_kid_the_set_lacks_or_names_another_key_with() {
    let subject = subject(JwsAlgorithm::EdDSA).await;
    let other = bare_key(&*subject_of_another_key().await);
    let jwt = signed_for_jwks(&subject, r#","kid":"signing""#, &json!({})).await;

    let without = vec![bare_key(&subject).with_kid("other"), bare_key(&subject)];
    assert_eq!(
        error(decode_with::<Value>(&jwt, without)),
        "No key of the JWK Set fits the JWT (EdDSA)."
    );

    let error = error(decode_with::<Value>(&jwt, vec![other.with_kid("signing")]));
    assert!(error.contains("signature verification failed"), "{error}");
}

#[tokio::test]
async fn decode_with_jwks_takes_the_only_fitting_key_when_no_kid_names_one() {
    let subject = subject(JwsAlgorithm::EdDSA).await;
    let key = bare_key(&subject);
    let other = bare_key(&*subject_of_another_key().await);
    let jwt = signed_for_jwks(&subject, "", &json!({})).await;

    assert!(decode_with::<Value>(&jwt, vec![key.clone().with_kid("signing")]).is_ok());

    assert_eq!(
        error(decode_with::<Value>(&jwt, vec![key.clone(), other.clone()])),
        "More than one key of the JWK Set fits the JWT (EdDSA)."
    );

    // A key for encryption or for another algorithm does not fit, and leaves the one that does.
    let mixed = vec![
        other.clone().with_key_use("enc"),
        other.clone().with_key_ops(["encrypt"]),
        other.with_alg("ES256"),
        key.with_alg("EdDSA"),
    ];
    assert!(decode_with::<Value>(&jwt, mixed).is_ok());
}

#[tokio::test]
async fn decode_with_jwks_leaves_keys_of_another_type_or_curve_out() {
    let subject = subject(JwsAlgorithm::EdDSA).await;
    let jwt = signed_for_jwks(&subject, "", &json!({})).await;
    // Keys of a federation entity's `jwks` without `use`: an encryption key and keys for other algorithms.
    let others: Vec<Jwk> = serde_json::from_value(json!([
        { "kty": "OKP", "crv": "X25519", "x": URL_SAFE_NO_PAD.encode([9u8; 32]) },
        {
            "kty": "EC", "crv": "P-256",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
        },
        { "kty": "RSA", "n": URL_SAFE_NO_PAD.encode([0xffu8; 256]), "e": "AQAB" },
        serde_json::to_value(crate::jwt::tests::subject(JwsAlgorithm::MlDsa44).await.public_jwk()).unwrap()
    ]))
    .unwrap();

    let keys = [others.clone(), vec![bare_key(&subject)]].concat();
    assert!(decode_with::<Value>(&jwt, keys).is_ok());

    assert_eq!(
        error(decode_with::<Value>(&jwt, others)),
        "No key of the JWK Set fits the JWT (EdDSA)."
    );
}

#[tokio::test]
async fn decode_with_jwks_verifies_ml_dsa_with_the_akp_key_of_its_algorithm() {
    let claims = json!({ "client_id": "openid_federation:https://verifier.example" });
    for algorithm in ML_DSA {
        let subject = subject(algorithm).await;
        let key = subject.public_jwk().clone();
        let of_another_parameter_set = crate::jwt::tests::subject(match algorithm {
            JwsAlgorithm::MlDsa87 => JwsAlgorithm::MlDsa44,
            _ => JwsAlgorithm::MlDsa87,
        })
        .await
        .public_jwk()
        .clone();
        let ed25519 = bare_key(&*subject_of_another_key().await);

        // Without a `kid`: of the keys of the set, only the `AKP` key of the algorithm fits.
        let without_kid = signed_for_jwks(&subject, "", &claims).await;
        let keys = vec![of_another_parameter_set.clone(), ed25519, key.clone()];
        assert_eq!(decode_with::<Value>(&without_kid, keys).unwrap(), claims, "{algorithm}");

        // With a `kid`, which another key has too.
        let with_kid = signed_for_jwks(&subject, &format!(r#","kid":"{KID}""#), &claims).await;
        let named = vec![
            of_another_parameter_set.clone().with_kid(KID),
            key.clone().with_kid(KID),
        ];
        assert_eq!(decode_with::<Value>(&with_kid, named).unwrap(), claims);

        assert_eq!(
            error(decode_with::<Value>(
                &with_kid,
                vec![of_another_parameter_set.clone().with_kid(KID)]
            )),
            format!("No key of the JWK Set fits the JWT ({algorithm}).")
        );

        // An `AKP` key without its `alg` is a key of no algorithm, and one relabelled is not the key that signed.
        assert_eq!(
            error(decode_with::<Value>(&without_kid, vec![only(&key, &["kty", "pub"])])),
            format!("No key of the JWK Set fits the JWT ({algorithm}).")
        );
        let relabelled = of_another_parameter_set.with_alg(algorithm.as_str());
        assert!(decode_with::<Value>(&without_kid, vec![relabelled]).is_err());
    }
}

#[tokio::test]
async fn a_jwk_set_leaves_out_keys_without_the_members_of_their_type() {
    // RFC 7517, Section 5: keys "that are missing required members" are ignored.
    let subject = subject(JwsAlgorithm::EdDSA).await;
    let key = serde_json::to_value(bare_key(&subject)).unwrap();
    let jwks: JwkSet = serde_json::from_value(json!({
        "keys": [
            { "kty": "OKP", "crv": "Ed25519", "kid": "okp-without-x" },
            { "kty": "OKP", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "kid": "okp-without-crv" },
            { "kty": "EC", "crv": "P-256", "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "kid": "ec-without-y" },
            { "kty": "RSA", "e": "AQAB", "kid": "rsa-without-n" },
            { "kty": "AKP", "alg": "ML-DSA-44", "kid": "akp-without-pub" },
            { "kty": "AKP", "pub": "AAAA", "kid": "akp-without-alg" },
            key,
            { "kty": "FUTURE", "kid": "of-a-type-to-come" }
        ]
    }))
    .unwrap();

    let kids: Vec<_> = jwks.keys.iter().map(Jwk::kid).collect();
    assert_eq!(kids, [None, Some("of-a-type-to-come")]);

    // The one key that is left is the one a JWT without a `kid` is verified with.
    let jwt = signed_for_jwks(&subject, "", &json!({})).await;
    assert!(decode_with_jwks::<Value>(&jwt, &jwks, ALL, &DefaultVerifier).is_ok());

    // A set built in code is not filtered when it is built: such a key fits no JWT all the same.
    let incomplete: Jwk = serde_json::from_value(json!({ "kty": "OKP", "crv": "Ed25519" })).unwrap();
    assert!(decode_with::<Value>(&jwt, vec![incomplete.clone(), bare_key(&subject)]).is_ok());
    assert_eq!(
        error(decode_with::<Value>(&jwt, vec![incomplete])),
        "No key of the JWK Set fits the JWT (EdDSA)."
    );
}

#[tokio::test]
async fn a_jwk_set_leaves_out_keys_with_values_out_of_range() {
    // RFC 7517, Section 5: keys "for which values are out of the supported ranges" are ignored.
    let subject = subject(JwsAlgorithm::EdDSA).await;
    let ml_dsa_44 = crate::jwt::tests::subject(JwsAlgorithm::MlDsa44)
        .await
        .public_jwk()
        .clone();
    let of = |length: usize| URL_SAFE_NO_PAD.encode(vec![7u8; length]);
    let rsa = |modulus: &[u8], e: &str| json!({ "kty": "RSA", "n": URL_SAFE_NO_PAD.encode(modulus), "e": e });
    let read = |entry: &Value| -> Vec<Jwk> {
        serde_json::from_value::<JwkSet>(json!({ "keys": [entry] }))
            .unwrap()
            .keys
    };

    for entry in [
        json!({ "kty": "OKP", "crv": "Ed25519", "x": "***" }),
        json!({ "kty": "OKP", "crv": "Ed25519", "x": of(3) }),
        json!({ "kty": "OKP", "crv": "Ed25519", "x": of(33) }),
        // 32 bytes that are no point of the curve.
        json!({ "kty": "OKP", "crv": "Ed25519", "x": of(32) }),
        json!({ "kty": "OKP", "crv": "X25519", "x": of(31) }),
        json!({ "kty": "EC", "crv": "P-256", "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "***" }),
        json!({ "kty": "EC", "crv": "P-256", "x": of(33), "y": of(32) }),
        json!({ "kty": "EC", "crv": "P-256", "x": of(32), "y": of(32) }),
        json!({ "kty": "EC", "crv": "secp256k1", "x": of(31), "y": of(32) }),
        json!({ "kty": "EC", "crv": "P-384", "x": of(32), "y": of(32) }),
        rsa(&[1, 0, 1], "AQAB"),
        // A modulus of 2047 bits.
        rsa(&[&[0x7f][..], &[0xff; 255]].concat(), "AQAB"),
        rsa(&[0xff; 256], ""),
        // An even modulus is no product of two primes of that size.
        rsa(&[&[0x80][..], &[0x00; 255]].concat(), "AQAB"),
        // An exponent that is even, or 1, with and without a leading zero byte.
        rsa(&[0xff; 256], "AQAC"),
        rsa(&[0xff; 256], "AQ"),
        rsa(&[0xff; 256], "AAE"),
        // An exponent that is the modulus, with and without a leading zero byte, or more than it.
        rsa(&[0xff; 256], &URL_SAFE_NO_PAD.encode([0xff; 256])),
        rsa(
            &[0xff; 256],
            &URL_SAFE_NO_PAD.encode([&[0x00][..], &[0xff; 256]].concat()),
        ),
        rsa(
            &[0xff; 256],
            &URL_SAFE_NO_PAD.encode([&[0x01][..], &[0x00; 255], &[0x01]].concat()),
        ),
        json!({ "kty": "RSA", "n": "***", "e": "AQAB" }),
        json!({ "kty": "AKP", "alg": "ML-DSA-44", "pub": "***" }),
        json!({ "kty": "AKP", "alg": "ML-DSA-44", "pub": of(3) }),
        json!({ "kty": "AKP", "alg": "ML-DSA-65", "pub": ml_dsa_44.pub_key() }),
        json!({ "kty": "AKP", "alg": "ES256", "pub": ml_dsa_44.pub_key() }),
    ] {
        assert_eq!(read(&entry), [], "{entry}");
    }

    for entry in [
        serde_json::to_value(bare_key(&subject)).unwrap(),
        json!({ "kty": "OKP", "crv": "X25519", "x": of(32) }),
        serde_json::to_value(es256_key()).unwrap(),
        serde_json::to_value(es256k_key()).unwrap(),
        // The size of its coordinates is all that is known of a P-384 key.
        json!({ "kty": "EC", "crv": "P-384", "x": of(48), "y": of(48) }),
        serde_json::to_value(&rs256_jwks().keys[0]).unwrap(),
        // 2048 bits after a zero byte.
        rsa(&[&[0x00, 0x80][..], &[0x00; 254], &[0x01]].concat(), "AQAB"),
        // The largest exponent below the modulus that is odd.
        rsa(
            &[0xff; 256],
            &URL_SAFE_NO_PAD.encode([&[0xff; 255][..], &[0xfd]].concat()),
        ),
        serde_json::to_value(&ml_dsa_44).unwrap(),
        // Of a curve, an algorithm or a type the library does not know: there is nothing to check them against.
        json!({ "kty": "OKP", "crv": "Ed448", "x": of(3) }),
        json!({ "kty": "EC", "crv": "P-521", "x": of(3), "y": "***" }),
        json!({ "kty": "AKP", "alg": "SLH-DSA-SHA2-128s", "pub": of(3) }),
        json!({ "kty": "FUTURE", "x": "***" }),
    ] {
        assert_eq!(read(&entry).len(), 1, "{entry}");
    }

    // Whether the coordinates are a point of secp256k1 is checked where the curve is in the build.
    let no_point = json!({ "kty": "EC", "crv": "secp256k1", "x": of(32), "y": of(32) });
    assert_eq!(read(&no_point).is_empty(), cfg!(feature = "secp256k1"));

    // Next to the key that signed, such an entry leaves the choice of the key as it is: for a JWT without a `kid`,
    // and for one whose `kid` both have. A set built in code is not filtered when it is built, and is read the same.
    let key = bare_key(&subject);
    let without_kid = signed_for_jwks(&subject, "", &json!({})).await;
    let with_kid = signed_for_jwks(&subject, &format!(r#","kid":"{KID}""#), &json!({})).await;
    for x in ["***", &of(3), &of(32)] {
        let entry = json!({ "kty": "OKP", "crv": "Ed25519", "x": x });
        let read: JwkSet = serde_json::from_value(json!({ "keys": [entry, key] })).unwrap();
        assert!(decode_with_jwks::<Value>(&without_kid, &read, ALL, &DefaultVerifier).is_ok());

        let entry: Jwk = serde_json::from_value(entry).unwrap();
        assert!(decode_with::<Value>(&without_kid, vec![entry.clone(), key.clone()]).is_ok());
        let named = vec![entry.clone().with_kid(KID), key.clone().with_kid(KID)];
        assert!(decode_with::<Value>(&with_kid, named).is_ok(), "{x}");

        // Alone, it fits no JWT, whatever the verifier.
        let verifier = Permissive::default();
        assert_eq!(
            error(decode_with_jwks::<Value>(
                &without_kid,
                &JwkSet { keys: vec![entry] },
                ALL,
                &verifier
            )),
            "No key of the JWK Set fits the JWT (EdDSA)."
        );
        assert_eq!(verifier.count(), 0);
    }
}

#[test]
fn a_jwk_set_leaves_out_the_entries_that_are_no_key() {
    // RFC 7517, Section 5: keys that are not understood, lack a required member or are out of range are ignored.
    let jwks: JwkSet = serde_json::from_value(json!({
        "keys": [
            { "kid": "without-kty", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" },
            { "kty": "OKP", "kid": "key_ops-no-list", "key_ops": "verify" },
            { "kty": "OKP", "kid": 7 },
            "no object",
            null,
            { "kty": "OKP", "kid": "signing", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" },
            { "kty": "FUTURE", "kid": "of-a-type-to-come" }
        ],
        "another_member": true
    }))
    .unwrap();

    let kids: Vec<_> = jwks.keys.iter().map(Jwk::kid).collect();
    assert_eq!(kids, [Some("signing"), Some("of-a-type-to-come")]);

    assert_eq!(jwks.find("signing").unwrap().crv(), Some("Ed25519"));
    assert_eq!(jwks.find("of-a-type-to-come").unwrap().kty(), "FUTURE");
    assert_eq!(jwks.find("without-kty"), None);

    // What is written is the keys that were read.
    assert_eq!(
        serde_json::to_value(&jwks).unwrap()["keys"].as_array().unwrap().len(),
        2
    );

    // The set itself has to be one.
    for no_set in [json!({}), json!({ "keys": {} }), json!({ "keys": null }), json!([])] {
        assert!(serde_json::from_value::<JwkSet>(no_set.clone()).is_err(), "{no_set}");
    }
    assert_eq!(
        serde_json::from_value::<JwkSet>(json!({ "keys": [] })).unwrap(),
        JwkSet::default()
    );
}

#[test]
fn find_gives_the_first_key_of_a_kid() {
    let key = |x: &str| -> Jwk {
        serde_json::from_value(json!({ "kty": "OKP", "crv": "Ed25519", "x": x, "kid": "signing" })).unwrap()
    };
    let jwks = JwkSet {
        keys: vec![key("first"), key("second")],
    };

    assert_eq!(jwks.find("signing"), Some(&key("first")));
    assert_eq!(jwks.find("another"), None);
}

// ML-DSA (RFC 9964), and one algorithm presented as another.

#[tokio::test]
async fn a_jwt_signed_with_ml_dsa_verifies_with_the_key_its_kid_names() {
    let claims = json!({ "iss": "did:test:123", "nonce": "n-0S6_WzA2Mj" });
    for algorithm in ML_DSA {
        let subject = subject(algorithm).await;
        let jwt = encode(subject.clone(), JwsHeader::new(algorithm), &claims, "did:test")
            .await
            .unwrap();

        // RFC 9964, Section 3: the algorithm by its name, the key an `AKP` key that names it too.
        assert_eq!(decode_header(&jwt).unwrap().alg(), algorithm.as_str());
        assert_eq!(
            extract_header(&jwt).unwrap(),
            (KID.to_string(), algorithm.as_str().to_string())
        );
        let key = subject.public_key(KID).await.unwrap();
        assert_eq!((key.kty(), key.alg()), ("AKP", Some(algorithm.as_str())));

        let decoded: Value = Validator::Subject(subject).decode(jwt, &[algorithm]).await.unwrap();
        assert_eq!(decoded, claims, "{algorithm}");
    }
}

#[tokio::test]
async fn a_tampered_ml_dsa_signature_or_payload_is_refused() {
    let subject = subject(JwsAlgorithm::MlDsa65).await;
    let jwt = encode(
        subject.clone(),
        JwsHeader::new(JwsAlgorithm::MlDsa65),
        json!({ "nonce": "n-0S6_WzA2Mj" }),
        "did:test",
    )
    .await
    .unwrap();
    let validator = Validator::Subject(subject);
    let (message, signature) = jwt.rsplit_once('.').unwrap();

    let mut tampered = URL_SAFE_NO_PAD.decode(signature).unwrap();
    tampered[100] ^= 0x01;
    let tampered_signature = [message, URL_SAFE_NO_PAD.encode(&tampered).as_str()].join(".");
    let error = validator.decode::<Value>(tampered_signature, ALL).await.unwrap_err();
    assert!(error.to_string().contains("signature verification failed"), "{error}");

    // The signature of ML-DSA-65 is 3309 bytes (RFC 9964, Section 4): a shorter one is none.
    let truncated = [message, URL_SAFE_NO_PAD.encode(&tampered[..3308]).as_str()].join(".");
    assert!(validator.decode::<Value>(truncated, ALL).await.is_err());

    let (header, _) = message.split_once('.').unwrap();
    let other_payload = base64_url_encode(&json!({ "nonce": "another" })).unwrap();
    let tampered_payload = [header, other_payload.as_str(), signature].join(".");
    let error = validator.decode::<Value>(tampered_payload, ALL).await.unwrap_err();
    assert!(error.to_string().contains("signature verification failed"), "{error}");
}

#[tokio::test]
async fn a_signature_is_not_verified_under_another_algorithm_than_its_key_has() {
    let claims = json!({ "nonce": "n-0S6_WzA2Mj" });
    let ml_dsa = subject(JwsAlgorithm::MlDsa65).await;
    let es256 = subject(JwsAlgorithm::ES256).await;
    let ml_dsa_44 = subject(JwsAlgorithm::MlDsa44).await;
    // A JWT `subject` signs with its key, over a header that names `claimed` as the algorithm: the signature is
    // one of the key over exactly this JWT.
    let claiming = async |subject: &KeyStoreSubject, claimed: &str| {
        let header = json!({ "alg": claimed, "kid": KID });
        subject.sign_as_is(&header, &claims).await.unwrap()
    };
    let refusal = async |jwt: &str, subject: &Arc<KeyStoreSubject>| {
        error(
            Validator::Subject(subject.clone())
                .decode::<Value>(jwt.to_string(), ALL)
                .await,
        )
    };

    // The controls: signed this way under the algorithm of the key, the JWTs verify.
    for (subject, algorithm) in [(&ml_dsa, "ML-DSA-65"), (&es256, "ES256")] {
        let jwt = claiming(subject, algorithm).await;
        let decoded: Value = Validator::Subject(subject.clone()).decode(jwt, ALL).await.unwrap();
        assert_eq!(decoded, claims);
    }

    // An ML-DSA signature presented as ES256: the ML-DSA key is no key of ES256, and the P-256 key did not sign.
    let as_es256 = claiming(&ml_dsa, "ES256").await;
    assert_eq!(
        refusal(&as_es256, &ml_dsa).await,
        "The key is not one ES256 signs with."
    );
    let with_the_p256_key = refusal(&as_es256, &es256).await;
    assert!(with_the_p256_key.contains("signature"), "{with_the_p256_key}");

    // An ES256 signature presented as ML-DSA-65.
    let as_ml_dsa = claiming(&es256, "ML-DSA-65").await;
    assert_eq!(
        refusal(&as_ml_dsa, &es256).await,
        "The key is not one ML-DSA-65 signs with."
    );
    let with_the_ml_dsa_key = refusal(&as_ml_dsa, &ml_dsa).await;
    assert!(with_the_ml_dsa_key.contains("signature"), "{with_the_ml_dsa_key}");

    // An ML-DSA-65 signature presented under another parameter set.
    let as_ml_dsa_44 = claiming(&ml_dsa, "ML-DSA-44").await;
    assert_eq!(
        refusal(&as_ml_dsa_44, &ml_dsa).await,
        "The key is not one ML-DSA-44 signs with."
    );
    let with_the_ml_dsa_44_key = refusal(&as_ml_dsa_44, &ml_dsa_44).await;
    assert!(with_the_ml_dsa_44_key.contains("signature"), "{with_the_ml_dsa_44_key}");

    // The same with the key given to `decode`, and with the algorithm of the signature the only one accepted.
    let ml_dsa_key = ml_dsa.public_jwk().clone();
    let es256_key = bare_key(&es256);
    assert_eq!(
        error(decode::<Value>(
            &as_es256,
            &ml_dsa_key,
            &[JwsAlgorithm::MlDsa65],
            &DefaultVerifier
        )),
        "A JWT signed with ES256 is not accepted here."
    );
    assert_eq!(
        error(decode::<Value>(
            &as_ml_dsa,
            &es256_key,
            &[JwsAlgorithm::ES256],
            &DefaultVerifier
        )),
        "A JWT signed with ML-DSA-65 is not accepted here."
    );
    assert_eq!(
        error(decode::<Value>(&as_es256, &ml_dsa_key, ALL, &DefaultVerifier)),
        "The key is not one ES256 signs with."
    );
    assert_eq!(
        error(decode::<Value>(&as_ml_dsa, &es256_key, ALL, &DefaultVerifier)),
        "The key is not one ML-DSA-65 signs with."
    );
}

// The public key of a signer as a JWK.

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
fn public_jwk_of_an_ed25519_key() {
    // The key of RFC 8037, Appendix A.2.
    let x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

    let jwk = public_jwk(&URL_SAFE_NO_PAD.decode(x).unwrap(), JwsAlgorithm::EdDSA).unwrap();

    assert_eq!(
        serde_json::to_value(jwk).unwrap(),
        json!({ "kty": "OKP", "crv": "Ed25519", "x": x })
    );
}

#[test]
fn public_jwk_refuses_a_key_that_does_not_fit_the_algorithm() {
    // A compressed point, an Ed25519 key for ES256, and an algorithm without a JWK form here.
    assert!(public_jwk(&[0x02; 33], JwsAlgorithm::ES256).is_err());
    assert!(public_jwk(&[0x00; 32], JwsAlgorithm::ES256).is_err());
    assert!(public_jwk(&[0x00; 31], JwsAlgorithm::EdDSA).is_err());
    assert!(public_jwk(&[0x00; 32], JwsAlgorithm::RS256).is_err());
    // The length of an ML-DSA-65 key, for an algorithm that is not ML-DSA.
    assert!(public_jwk(&[0x00; 1952], JwsAlgorithm::RS256).is_err());
    assert!(public_jwk(&[0x00; 1952], JwsAlgorithm::EdDSA).is_err());
    assert!(public_jwk(&[0x00; 1952], JwsAlgorithm::ES256).is_err());
}

#[test]
fn public_jwk_refuses_bytes_that_are_no_point_of_the_curve() {
    // 32 bytes that decompress to no point of Ed25519, and 65 bytes that are no point of P-256.
    assert!(public_jwk(&[7u8; 32], JwsAlgorithm::EdDSA).is_err());
    let no_point = [vec![0x04], vec![7u8; 64]].concat();
    assert!(public_jwk(&no_point, JwsAlgorithm::ES256).is_err());
}

// RS256 and PS256 (`rsa`), ES256K (`secp256k1`).

/// The JWS of RFC 7515, Appendix A.2, made with RS256.
const RS256_JWT: &str = "eyJhbGciOiJSUzI1NiJ9\
    .eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ\
    .cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1\
    dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDw\
    usC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw";

/// The JWS of RFC 7515, Appendix A.3: ES256.
const ES256_JWT: &str = "eyJhbGciOiJFUzI1NiJ9\
    .eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ\
    .DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

/// The public key of RFC 7515, Appendix A.3.
fn es256_key() -> Jwk {
    serde_json::from_value(json!({
        "kty": "EC",
        "crv": "P-256",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
    }))
    .unwrap()
}

#[test]
fn the_es256_jws_of_rfc7515_is_verified() {
    let claims = json!({ "iss": "joe", "exp": 1300819380, "http://example.com/is_root": true });

    let with_the_key: Value = decode(ES256_JWT, &es256_key(), &[JwsAlgorithm::ES256], &DefaultVerifier).unwrap();
    assert_eq!(with_the_key, claims);
    let with_the_set: Value = decode_with(ES256_JWT, vec![es256_key()]).unwrap();
    assert_eq!(with_the_set, claims);
}

/// The public key of RFC 7515, Appendix A.2, as the only key of a JWK Set.
fn rs256_jwks() -> JwkSet {
    serde_json::from_value(json!({
        "keys": [{
            "kty": "RSA",
            "n": "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-\
                  SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS\
                  -UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2\
                  ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ",
            "e": "AQAB"
        }]
    }))
    .unwrap()
}

/// An RSA entry whose modulus or exponent is of no RSA key fits no JWT: next to the key that signed, a JWT without a
/// `kid` is verified with that key, in a set that was read and in one built in code.
#[test]
fn an_rsa_entry_that_is_no_key_leaves_the_choice_of_the_key_as_it_is() {
    let key = rs256_jwks().keys[0].clone();
    let (modulus, _) = key.rsa_public_components().unwrap();
    let even_modulus = [&modulus[..modulus.len() - 1], &[modulus[modulus.len() - 1] & 0xfe]].concat();
    let n = URL_SAFE_NO_PAD.encode(&modulus);

    for entry in [
        json!({ "kty": "RSA", "n": URL_SAFE_NO_PAD.encode(even_modulus), "e": "AQAB" }),
        json!({ "kty": "RSA", "n": n, "e": "AQAC" }),
        json!({ "kty": "RSA", "n": n, "e": "AQ" }),
        json!({ "kty": "RSA", "n": n, "e": n }),
    ] {
        let read: JwkSet = serde_json::from_value(json!({ "keys": [entry, key] })).unwrap();
        assert_eq!(read.keys, std::slice::from_ref(&key), "{entry}");

        let built = JwkSet {
            keys: vec![serde_json::from_value(entry.clone()).unwrap(), key.clone()],
        };
        let verifier = Permissive::default();
        assert!(
            decode_with_jwks::<Value>(RS256_JWT, &built, &[JwsAlgorithm::RS256], &verifier).is_ok(),
            "{entry}"
        );
        assert_eq!(verifier.count(), 1);
        #[cfg(feature = "rsa")]
        assert!(
            decode_with_jwks::<Value>(RS256_JWT, &built, &[JwsAlgorithm::RS256], &DefaultVerifier).is_ok(),
            "{entry}"
        );
    }
}

#[cfg(feature = "rsa")]
#[test]
fn rs256_is_verified_with_the_rsa_feature() {
    let accepted_algorithms = [JwsAlgorithm::RS256];

    let claims: Value = decode_with_jwks(RS256_JWT, &rs256_jwks(), &accepted_algorithms, &DefaultVerifier).unwrap();
    assert_eq!(
        claims,
        json!({ "iss": "joe", "exp": 1300819380, "http://example.com/is_root": true })
    );
    let key = &rs256_jwks().keys[0];
    assert!(decode::<Value>(RS256_JWT, key, &accepted_algorithms, &DefaultVerifier).is_ok());

    // Not as another algorithm of the same key type, and not unless the caller accepts it.
    assert_eq!(
        error(decode_with_jwks::<Value>(
            RS256_JWT,
            &rs256_jwks(),
            &[JwsAlgorithm::PS256, JwsAlgorithm::EdDSA],
            &DefaultVerifier
        )),
        "A JWT signed with RS256 is not accepted here."
    );
    let (message, signature) = RS256_JWT.rsplit_once('.').unwrap();
    let tampered = format!("{message}.{}", signature.replacen('c', "d", 1));
    let error = error(decode_with_jwks::<Value>(
        &tampered,
        &rs256_jwks(),
        &accepted_algorithms,
        &DefaultVerifier,
    ));
    assert!(error.contains("signature verification failed"), "{error}");
}

#[cfg(not(feature = "rsa"))]
#[test]
fn rs256_is_not_verified_without_the_rsa_feature() {
    let error = error(decode_with_jwks::<Value>(
        RS256_JWT,
        &rs256_jwks(),
        &[JwsAlgorithm::RS256],
        &DefaultVerifier,
    ));
    assert!(error.contains("RS256 is not supported"), "{error}");
}

/// A JWT signed with ES256K, and the key that signed it.
const ES256K_JWT: &str = "eyJhbGciOiJFUzI1NksiLCJraWQiOiJkaWQ6dGVzdDoxMjMja2V5LTEifQ\
    .eyJpc3MiOiJkaWQ6dGVzdDoxMjMiLCJub25jZSI6Im4tMFM2X1d6QTJNaiJ9\
    .6lBFKxeOpyKaN_27TYJRR4nEOIRSydPbHLWVUUTWkNcdtSMpOmktOYyoK5wVWqV2wG5-prWA1n7429Vglcl-kw";

fn es256k_key() -> Jwk {
    serde_json::from_value(json!({
        "kty": "EC", "crv": "secp256k1",
        "x": "9ilaS_ps-U5KYSq9QDEq9tbV6-Re2GPshjCL92vtXjM",
        "y": "6nIJjEBBfK_PbLN0czsCT2MYE_xGI4k0FF_4kwEIJZk"
    }))
    .unwrap()
}

#[cfg(feature = "secp256k1")]
#[tokio::test]
async fn es256k_is_verified_with_the_secp256k1_feature() {
    let accepted_algorithms = [JwsAlgorithm::ES256K];
    let claims: Value = decode(ES256K_JWT, &es256k_key(), &accepted_algorithms, &DefaultVerifier).unwrap();
    assert_eq!(claims, json!({ "iss": "did:test:123", "nonce": "n-0S6_WzA2Mj" }));

    // A subject with a secp256k1 key signs and verifies on every path, and not with a P-256 key under ES256.
    let subject = subject(JwsAlgorithm::ES256K).await;
    assert_eq!(
        (subject.public_jwk().kty(), subject.public_jwk().crv()),
        ("EC", Some("secp256k1"))
    );
    let results = on_every_path(&subject, "", r#"{"nonce":"n-0S6_WzA2Mj"}"#, &accepted_algorithms).await;
    assert_eq!(results.len(), 3);
    for (path, result) in results {
        assert_eq!(result.unwrap(), json!({ "nonce": "n-0S6_WzA2Mj" }), "{path}");
    }
    let as_es256 = subject
        .sign_as_is(&json!({ "alg": "ES256", "kid": KID }), &json!({}))
        .await
        .unwrap();
    assert_eq!(
        error(Validator::Subject(subject).decode::<Value>(as_es256, ALL).await),
        "The key is not one ES256 signs with."
    );
}

#[cfg(not(feature = "secp256k1"))]
#[test]
fn es256k_is_not_verified_without_the_secp256k1_feature() {
    let error = error(decode::<Value>(
        ES256K_JWT,
        &es256k_key(),
        &[JwsAlgorithm::ES256K],
        &DefaultVerifier,
    ));
    assert!(error.contains("ES256K is not supported"), "{error}");
}
