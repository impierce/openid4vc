use super::id_token_builder::IdTokenBuilder;
use crate::siopv2::SIOPv2;
use crate::{StandardClaimsValues, parse_other};
use anyhow::{Result, ensure};
use chrono::Utc;
use oid4vc_core::authorization_request::{AuthorizationRequest, Object};
use oid4vc_core::{JsonObject, RFC7519Claims};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;

/// An SIOPv2 [`IdToken`] as specified in the [SIOPv2 specification](https://openid.net/specs/openid-connect-self-issued-v2-1_0.html#name-self-issued-id-token)
/// and [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html#IDToken).
#[skip_serializing_none]
#[derive(Serialize, Deserialize, Debug, Default, PartialEq, Clone)]
pub struct IdToken {
    #[serde(flatten)]
    pub rfc7519_claims: RFC7519Claims,
    #[serde(flatten)]
    pub standard_claims: StandardClaimsValues,
    pub auth_time: Option<i64>,
    pub nonce: Option<String>,
    pub acr: Option<String>,
    pub amr: Option<Vec<String>>,
    pub azp: Option<String>,
    pub sub_jwk: Option<SubJwk>,
    #[serde(flatten, deserialize_with = "parse_other")]
    pub other: Option<JsonObject>,
}

impl IdToken {
    pub fn builder() -> IdTokenBuilder {
        IdTokenBuilder::new()
    }

    /// Checks that this ID Token, signed with the key `kid` names, answers `authorization_request`, as [SIOPv2,
    /// Section 11.1](https://openid.net/specs/openid-connect-self-issued-v2-1_0-13.html#name-self-issued-id-token-valida)
    /// has it for a subject that is a DID:
    ///
    /// - `iss` and `sub` are both the DID of `kid`: nobody else can speak for that DID.
    /// - `aud` is the `client_id` of the request.
    /// - `nonce` is the one of the request.
    /// - `exp` is present and not passed, and `nbf`, if present, is at most a minute ahead.
    ///
    /// The signature is the caller's to verify: [`RelyingParty::validate_response`](crate::RelyingParty::validate_response)
    /// does both.
    pub fn validate(&self, authorization_request: &AuthorizationRequest<Object<SIOPv2>>, kid: &str) -> Result<()> {
        let claims = &self.rfc7519_claims;
        let request = &authorization_request.body;
        let now = Utc::now().timestamp();

        let signer = kid
            .split_once('#')
            .map(|(did, _)| did)
            .filter(|did| did.starts_with("did:"));
        ensure!(signer.is_some(), "The `kid` of the ID Token is not a DID URL of a key.");
        ensure!(
            claims.iss.as_deref() == signer,
            "The `iss` of the ID Token is not the DID that signed it."
        );
        ensure!(
            claims.sub.as_deref() == signer,
            "The `sub` of the ID Token is not the DID that signed it."
        );
        ensure!(
            claims.aud.as_deref() == Some(request.client_id.as_str()),
            "The `aud` of the ID Token is not the `client_id` of the request."
        );
        ensure!(
            self.nonce.as_deref() == Some(request.extension.nonce.as_str()),
            "The `nonce` of the ID Token is not the one of the request."
        );
        ensure!(
            claims.exp.is_some_and(|exp| exp >= now),
            "The ID Token is expired or has no `exp`."
        );
        ensure!(
            claims.nbf.is_none_or(|nbf| nbf <= now + NOT_BEFORE_LEEWAY),
            "The ID Token is not valid yet."
        );

        Ok(())
    }
}

/// How many seconds the clock of the wallet may run ahead of the one of the relying party.
const NOT_BEFORE_LEEWAY: i64 = 60;

// TODO: Make feature complete.
#[derive(Serialize, Deserialize, Debug, Default, PartialEq, Clone)]
pub struct SubJwk {
    pub kty: String,
    pub n: String,
    pub e: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_id_token() {
        let id_token: IdToken = serde_json::from_str(
            r#"{
                "iss": "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
                "sub": "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
                "aud": "https://client.example.org/cb",
                "nonce": "n-0S6_WzA2Mj",
                "exp": 1311281970,
                "iat": 1311280970,
                "sub_jwk": {
                  "kty": "RSA",
                  "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
                  "e": "AQAB"
                }
            }"#,
        )
        .unwrap();
        assert_eq!(
            id_token,
            IdToken {
                rfc7519_claims: RFC7519Claims {
                    iss: Some("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs".to_string()),
                    sub: Some("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs".to_string()),
                    aud: Some("https://client.example.org/cb".to_string()),
                    exp: Some(1311281970),
                    iat: Some(1311280970),
                    ..Default::default()
                },
                nonce: Some("n-0S6_WzA2Mj".to_string()),
                sub_jwk: Some(SubJwk {
                    kty: "RSA".to_string(),
                    n: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw".to_string(),
                    e: "AQAB".to_string(),
                }),
                ..Default::default()
            }
        );
    }
}
