//! A JWK Set (RFC 7517, Section 5) and a compact JWT verified with its keys: the input is the JWK
//! Set, or one JWK, on its first line and the JWT on the rest. One JWK is read as the set with that
//! entry, so both forms are read by the rules of a set. Nothing panics. A JWK Set that parses holds
//! the entries that are keys and skips the others, and what it serializes to parses to the same
//! set; `find` returns a key with the `kid` asked for. A JWT that is verified, with the set or with
//! one of its keys, has a header that reads, with an algorithm that was accepted and no `crit`, a
//! payload that is a JSON object, and is refused when its algorithm is not accepted.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oid4vc_core::jwt::{DefaultVerifier, JwkSet, JwsAlgorithm, decode, decode_header, decode_with_jwks};
use serde_json::{Map, Value};

type Claims = Map<String, Value>;

/// What holds for a JWT that was verified with `accepted_algorithms`.
fn assert_verified(jwt: &str, accepted_algorithms: &[JwsAlgorithm]) -> JwsAlgorithm {
    let header = decode_header(jwt).expect("a verified JWT has a header that reads");
    let algorithm = header.algorithm().expect("a verified JWT names an algorithm");
    assert!(accepted_algorithms.contains(&algorithm));
    assert!(!header.has("crit"), "no critical extension is processed");
    algorithm
}

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let (keys, jwt) = input.split_once('\n').unwrap_or((input, ""));

    let Ok(jwks) = serde_json::from_str::<JwkSet>(keys)
        .or_else(|_| serde_json::from_str::<JwkSet>(&format!(r#"{{"keys":[{keys}]}}"#)))
    else {
        return;
    };
    let serialized = serde_json::to_string(&jwks).expect("a JWK Set serializes");
    let again: JwkSet = serde_json::from_str(&serialized).expect("a serialized JWK Set parses");
    assert_eq!(again, jwks, "every key of a JWK Set that parsed is written and read back");
    for key in &jwks.keys {
        if let Some(kid) = key.kid() {
            let found = jwks.find(kid).expect("a key of the set is found by its `kid`");
            assert_eq!(found.kid(), Some(kid));
        }
    }

    if decode_with_jwks::<Claims>(jwt, &jwks, JwsAlgorithm::ALL, &DefaultVerifier).is_ok() {
        let algorithm = assert_verified(jwt, JwsAlgorithm::ALL);
        assert!(decode_with_jwks::<Claims>(jwt, &jwks, &[algorithm], &DefaultVerifier).is_ok());
        let others: Vec<_> = JwsAlgorithm::ALL
            .iter()
            .copied()
            .filter(|other| *other != algorithm)
            .collect();
        assert!(
            decode_with_jwks::<Claims>(jwt, &jwks, &others, &DefaultVerifier).is_err(),
            "an algorithm that is not accepted is refused"
        );
    }
    for key in &jwks.keys {
        if decode::<Claims>(jwt, key, JwsAlgorithm::ALL, &DefaultVerifier).is_ok() {
            let algorithm = assert_verified(jwt, JwsAlgorithm::ALL);
            assert_eq!((key.kty(), key.crv()), algorithm.jwk_type(), "the key is one of the algorithm");
            assert!(decode::<Claims>(jwt, key, &[], &DefaultVerifier).is_err());
        }
    }
});
