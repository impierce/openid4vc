pub mod authorization_server_metadata;
pub mod credential_configurations_supported;
pub mod credential_issuer_identifier;
pub mod credential_issuer_metadata;

use self::{
    authorization_server_metadata::AuthorizationServerMetadata, credential_issuer_metadata::CredentialIssuerMetadata,
};
use crate::{
    credential_issuer::credential_configurations_supported::AlgIdentifier,
    proof::{ProofOfPossession, ProofType},
    proofs::Proofs,
};
use oid4vc_core::{
    Validator,
    authentication::subject::SigningSubject,
    jwt::{self, Jwk, JwsAlgorithm},
};

#[derive(Clone)]
pub struct CredentialIssuer {
    pub subject: SigningSubject,
    pub metadata: CredentialIssuerMetadata,
    pub authorization_server_metadata: AuthorizationServerMetadata,
}

/// The key a key proof proves possession of: what the credential is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofKey {
    /// Named by the proof's `kid` header: a key identifier, such as a DID URL.
    Kid(String),
    /// Carried in the proof's `jwk` header, with the public members of its type only: `kty`, `crv`, `x` and, for
    /// P-256, `y`; `kty`, `alg` and `pub` for an ML-DSA key, which is an `AKP` key (RFC 9964). Two proofs made with
    /// the same key give the same `ProofKey`, whatever else their `jwk` held.
    Jwk(Box<Jwk>),
}

/// A key proof that validated: its claims and the key it was verified with.
#[derive(Debug)]
pub struct ValidatedProof {
    pub proof_of_possession: ProofOfPossession,
    pub key: ProofKey,
}

impl CredentialIssuer {
    /// Validates key proofs that name their key by `kid`: each is verified with the key `validator` finds for its
    /// `kid`. A proof without a `kid` is refused. For proofs that name their key by `jwk`, see
    /// [`CredentialIssuer::validate_proofs_for_configuration`].
    ///
    /// `accepted_algorithms` are the algorithms this Credential Issuer takes key proofs in: a proof signed with
    /// another is refused before its key is looked up. Nothing of the metadata is consulted here.
    pub async fn validate_proofs(
        &self,
        proofs: Proofs,
        validator: Validator,
        accepted_algorithms: &[JwsAlgorithm],
    ) -> anyhow::Result<Vec<ProofOfPossession>> {
        if proofs.jwt.is_empty() {
            return Err(anyhow::anyhow!("No JWTs found in proofs"));
        }

        let mut validated_proofs = Vec::new();
        for jwt in &proofs.jwt {
            let proof_of_possession = validator.decode(jwt.clone(), accepted_algorithms).await?;
            validated_proofs.push(proof_of_possession);
        }

        Ok(validated_proofs)
    }

    /// Validates the key proofs of a Credential Request for the Credential Configuration it asks for, and returns
    /// each with the key it was verified with.
    ///
    /// - A proof that names its key by `kid` is verified with the key `validator` finds for it, as in
    ///   [`CredentialIssuer::validate_proofs`].
    /// - A proof that names its key by value (a `jwk` header and no `kid`) is verified with that key, and only when
    ///   `cryptographic_binding_methods_supported` of this Credential Configuration has `jwk`, or `cose_key` as for an
    ///   mdoc, which holds the same key in another representation. For any other configuration it is refused, also
    ///   when another configuration of this Credential Issuer binds to `jwk`. The
    ///   key is an Ed25519, a P-256 or an ML-DSA key ([`jwt::JWK_ALGORITHMS`]); an ML-DSA key has to be an `AKP` key
    ///   of the parameter set the proof is signed with ([`jwt::decode_with_jwk`]).
    ///
    /// Either kind has to be a key proof as OpenID4VCI 1.0, Appendix F.1 defines it:
    /// - its `typ` is `openid4vci-proof+jwt`, and it has no `crit` header;
    /// - it names its key in one of `kid`, `jwk` and `x5c` only. A header that is there with the value `null` counts;
    /// - it is signed with one of `accepted_algorithms`, the algorithms this Credential Issuer takes key proofs in,
    ///   that the Credential Configuration also lists for `jwt` proofs (`proof_signing_alg_values_supported`). For a
    ///   configuration without `jwt` in its `proof_types_supported`, `accepted_algorithms` alone decide. One that
    ///   has `jwt` there with an empty `proof_signing_alg_values_supported` takes no key proof;
    /// - it has an `iat`;
    /// - its `aud` is this Credential Issuer's identifier. The two are compared as URLs, as the identifier in the
    ///   metadata is one: `https://issuer.example` and `https://issuer.example/` are the same.
    ///
    /// The `nonce` is not checked here.
    ///
    /// The signature of a `jwk` proof shows possession of the key and nothing about who holds it: bind the credential
    /// to the returned [`ProofKey`], not to a claim of the proof.
    pub async fn validate_proofs_for_configuration(
        &self,
        proofs: Proofs,
        validator: Validator,
        credential_configuration_id: &str,
        accepted_algorithms: &[JwsAlgorithm],
    ) -> anyhow::Result<Vec<ValidatedProof>> {
        if proofs.jwt.is_empty() {
            return Err(anyhow::anyhow!("No JWTs found in proofs"));
        }

        let credential_configuration = self
            .metadata
            .credential_configurations_supported
            .get(credential_configuration_id)
            .ok_or_else(|| anyhow::anyhow!("Unknown Credential Configuration `{credential_configuration_id}`"))?;
        let binds_to_a_key = credential_configuration
            .cryptographic_binding_methods_supported
            .iter()
            .any(|binding_method| matches!(binding_method.as_str(), "jwk" | "cose_key"));
        // The algorithms listed for `jwt` proofs narrow what the issuer accepts, and never widen it.
        let listed_algorithms = credential_configuration
            .proof_types_supported
            .get(&ProofType::Jwt)
            .map(|key_proof_metadata| &key_proof_metadata.proof_signing_alg_values_supported);
        let accepted_algorithms: Vec<JwsAlgorithm> = accepted_algorithms
            .iter()
            .filter(|algorithm| {
                listed_algorithms.is_none_or(|listed| listed.contains(&AlgIdentifier::String(algorithm.to_string())))
            })
            .copied()
            .collect();

        let mut validated_proofs = Vec::new();
        for jwt in &proofs.jwt {
            let header = jwt::decode_header(jwt)?;
            ensure_key_proof_typ(header.typ())?;
            // "jwk: ... It MUST NOT be present if kid is present", and the same for `x5c` (Appendix F.1).
            let key_references = ["kid", "jwk", "x5c"].into_iter().filter(|name| header.has(name));
            anyhow::ensure!(
                key_references.count() <= 1,
                "A key proof has to name its key in one of `kid`, `jwk` and `x5c` only"
            );
            anyhow::ensure!(
                header
                    .algorithm()
                    .is_ok_and(|algorithm| accepted_algorithms.contains(&algorithm)),
                "The Credential Configuration `{credential_configuration_id}` takes no key proof signed with {}",
                header.alg()
            );

            let validated_proof = if header.has("jwk") {
                anyhow::ensure!(
                    binds_to_a_key,
                    "The Credential Configuration `{credential_configuration_id}` does not bind to a JWK: a key proof \
                     has to name its key by `kid`"
                );
                let (proof_of_possession, jwk) =
                    jwt::decode_with_jwk(jwt, &accepted_algorithms, validator.jws_verifier())?;
                ValidatedProof {
                    proof_of_possession,
                    key: ProofKey::Jwk(Box::new(jwk)),
                }
            } else {
                let (kid, _) = jwt::extract_header(jwt)?;
                ValidatedProof {
                    proof_of_possession: validator.decode(jwt.clone(), &accepted_algorithms).await?,
                    key: ProofKey::Kid(kid),
                }
            };
            let claims = &validated_proof.proof_of_possession.rfc7519_claims;
            anyhow::ensure!(claims.iat.is_some(), "A key proof has to have an `iat`");
            let is_for_this_issuer = claims
                .aud
                .as_deref()
                .and_then(|aud| url::Url::parse(aud).ok())
                .is_some_and(|aud| aud == self.metadata.credential_issuer.url());
            anyhow::ensure!(
                is_for_this_issuer,
                "The `aud` of a key proof has to be the Credential Issuer Identifier"
            );
            validated_proofs.push(validated_proof);
        }

        Ok(validated_proofs)
    }
}

/// "typ: REQUIRED. MUST be openid4vci-proof+jwt" (OpenID4VCI 1.0, Appendix F.1). Compared as a media type (RFC 7515,
/// Section 4.1.9): case-insensitively, `application/` optional.
fn ensure_key_proof_typ(typ: Option<&str>) -> anyhow::Result<()> {
    let lowercase = typ.map(str::to_ascii_lowercase);
    let media_type = lowercase
        .as_deref()
        .map(|typ| typ.strip_prefix("application/").unwrap_or(typ));
    anyhow::ensure!(
        media_type == Some("openid4vci-proof+jwt"),
        "The typ of a key proof is {typ:?}, not \"openid4vci-proof+jwt\""
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        credential_issuer::credential_configurations_supported::CredentialConfigurationsSupportedObject,
        proof::{KeyProofMetadata, Proof, ProofKeyReference, ProofType},
    };
    use oid4vc_core::jwt::JwsHeader;
    use oid4vc_core::test_utils::{KeyStoreSubject, MockVerifier, TestSubject, WithVerifier};
    use std::sync::Arc;

    const ALL: &[JwsAlgorithm] = JwsAlgorithm::ALL;
    const KID: &str = "did:test:123#key-1";
    /// The claims a key proof has to have, as the text of a payload.
    const CLAIMS: &str = r#"{"aud":"https://credential-issuer.example.com","iat":1701960444}"#;

    /// A Credential Issuer with one Credential Configuration per entry: its identifier and what it binds to.
    fn credential_issuer_binding(configurations: &[(&str, &[&str])]) -> CredentialIssuer {
        CredentialIssuer {
            subject: Arc::new(TestSubject::default()),
            metadata: CredentialIssuerMetadata {
                credential_issuer: "https://credential-issuer.example.com".parse().unwrap(),
                credential_configurations_supported: configurations
                    .iter()
                    .map(|(id, binding_methods)| {
                        let credential_configuration = CredentialConfigurationsSupportedObject {
                            cryptographic_binding_methods_supported: binding_methods
                                .iter()
                                .map(ToString::to_string)
                                .collect(),
                            ..Default::default()
                        };
                        (id.to_string(), credential_configuration)
                    })
                    .collect(),
                ..Default::default()
            },
            authorization_server_metadata: AuthorizationServerMetadata::default(),
        }
    }

    /// An issuer that binds one credential to a JWK and another to identifiers only.
    fn mixed_credential_issuer() -> CredentialIssuer {
        credential_issuer_binding(&[("BoundToJwk", &["jwk"]), ("BoundToDid", &["did:test"])])
    }

    /// An issuer whose one Credential Configuration, `Any`, binds to a JWK and to `did:test`, and lists these
    /// algorithms for `jwt` proofs: `None` for a configuration without `proof_types_supported`.
    fn credential_issuer_listing(algorithms: Option<&[&str]>) -> CredentialIssuer {
        let mut credential_issuer = credential_issuer_binding(&[("Any", &["jwk", "did:test"])]);
        if let Some(algorithms) = algorithms {
            let configurations = &mut credential_issuer.metadata.credential_configurations_supported;
            configurations.get_mut("Any").unwrap().proof_types_supported = [(
                ProofType::Jwt,
                KeyProofMetadata {
                    proof_signing_alg_values_supported: algorithms
                        .iter()
                        .map(|algorithm| AlgIdentifier::String(algorithm.to_string()))
                        .collect(),
                },
            )]
            .into_iter()
            .collect();
        }
        credential_issuer
    }

    async fn proofs(key_reference: ProofKeyReference) -> Proofs {
        let subject = TestSubject::new("did:test:123".to_string(), KID.to_string()).unwrap();
        let Proof::Jwt { jwt } = Proof::builder()
            .proof_type(ProofType::Jwt)
            .algorithm(JwsAlgorithm::EdDSA)
            .signer(Arc::new(subject))
            .subject_syntax_type("did:test")
            .key_reference(key_reference)
            .aud("https://credential-issuer.example.com")
            .iat(1_701_960_444)
            .nonce("LarRGSbmUPYtRYO6BQ4yn8")
            .build()
            .await
            .unwrap();
        Proofs { jwt: vec![jwt] }
    }

    fn validator() -> Validator {
        Validator::Verifier(Arc::new(MockVerifier::new()))
    }

    /// A wallet's subject with a new key for `algorithm`, named [`KID`].
    async fn wallet(algorithm: JwsAlgorithm) -> Arc<KeyStoreSubject> {
        Arc::new(KeyStoreSubject::new("did:test:123", "key-1", algorithm).await.unwrap())
    }

    const ML_DSA: [JwsAlgorithm; 3] = [JwsAlgorithm::MlDsa44, JwsAlgorithm::MlDsa65, JwsAlgorithm::MlDsa87];

    /// The key of `subject` as a `jwk` header carries it: for an ML-DSA key, an `AKP` key with `kty`, `alg` and `pub`
    /// (RFC 9964, Section 3).
    fn jwk_of(subject: &KeyStoreSubject) -> Jwk {
        let key = subject.public_jwk();
        match subject.algorithm() {
            JwsAlgorithm::EdDSA => jwt::public_jwk(&key.ed25519_public_bytes().unwrap(), JwsAlgorithm::EdDSA).unwrap(),
            JwsAlgorithm::ES256 => jwt::public_jwk(&key.p256_public_bytes().unwrap(), JwsAlgorithm::ES256).unwrap(),
            algorithm => serde_json::from_value(serde_json::json!({
                "kty": "AKP",
                "alg": algorithm.as_str(),
                "pub": key.pub_key().unwrap()
            }))
            .unwrap(),
        }
    }

    /// A proof `subject` signs that names its key by `kid`. The header is the one of a key proof followed by
    /// `header_suffix`, which is text, as is `payload`: for a header or a payload no JSON value serializes to.
    async fn kid_proof(subject: &KeyStoreSubject, header_suffix: &str, payload: &str) -> Proofs {
        let header = format!(
            r#"{{"alg":"{}","typ":"openid4vci-proof+jwt","kid":"{KID}"{header_suffix}}}"#,
            subject.algorithm()
        );
        Proofs {
            jwt: vec![subject.sign_text(&header, payload).await.unwrap()],
        }
    }

    /// As [`kid_proof`], for a proof that names its key by `jwk`: the key of `subject` with `jwk_members` added.
    async fn jwk_proof(subject: &KeyStoreSubject, jwk_members: serde_json::Value, header_suffix: &str) -> Proofs {
        let mut jwk = serde_json::to_value(jwk_of(subject)).unwrap();
        jwk.as_object_mut()
            .unwrap()
            .extend(jwk_members.as_object().unwrap().clone());
        let header = format!(
            r#"{{"alg":"{}","typ":"openid4vci-proof+jwt","jwk":{jwk}{header_suffix}}}"#,
            subject.algorithm()
        );
        Proofs {
            jwt: vec![subject.sign_text(&header, CLAIMS).await.unwrap()],
        }
    }

    #[tokio::test]
    async fn a_jwk_proof_is_valid_for_a_configuration_binding_to_jwk_and_gives_its_key() {
        use oid4vc_core::Verify as _;

        let key = MockVerifier::new().public_key(KID).await.unwrap();

        let validated = mixed_credential_issuer()
            .validate_proofs_for_configuration(proofs(ProofKeyReference::Jwk).await, validator(), "BoundToJwk", ALL)
            .await
            .unwrap();

        assert_eq!(validated.len(), 1);
        assert_eq!(validated[0].key, ProofKey::Jwk(Box::new(key)));
        assert_eq!(
            validated[0].proof_of_possession.nonce.as_deref(),
            Some("LarRGSbmUPYtRYO6BQ4yn8")
        );
    }

    #[tokio::test]
    async fn a_jwk_proof_is_valid_for_a_configuration_binding_to_a_cose_key() {
        use oid4vc_core::Verify as _;

        let key = MockVerifier::new().public_key(KID).await.unwrap();

        let validated = credential_issuer_binding(&[("Mdoc", &["cose_key"])])
            .validate_proofs_for_configuration(proofs(ProofKeyReference::Jwk).await, validator(), "Mdoc", ALL)
            .await
            .unwrap();

        assert_eq!(validated[0].key, ProofKey::Jwk(Box::new(key)));
    }

    #[tokio::test]
    async fn proofs_made_with_the_same_key_give_the_same_proof_key_whatever_else_their_jwk_holds() {
        let credential_issuer = credential_issuer_listing(None);
        for algorithm in jwt::JWK_ALGORITHMS {
            let subject = wallet(algorithm).await;
            let key = ProofKey::Jwk(Box::new(jwk_of(&subject)));
            // The `alg` of an `AKP` key is a member of its type: it is the algorithm of the proof.
            let another_alg = if ML_DSA.contains(&algorithm) {
                algorithm.as_str()
            } else {
                "RS256"
            };

            for jwk_members in [
                serde_json::json!({}),
                serde_json::json!({ "kid": "did:example:someone-else#key-1" }),
                serde_json::json!({ "use": "sig", "alg": algorithm.as_str(), "key_ops": ["verify"] }),
                serde_json::json!({ "use": "enc", "alg": another_alg, "key_ops": ["encrypt"] }),
                serde_json::json!({ "x5c": ["MIIB"], "a_member_of_its_own": true }),
            ] {
                let proofs = jwk_proof(&subject, jwk_members.clone(), "").await;
                let validated = credential_issuer
                    .validate_proofs_for_configuration(proofs, Validator::Subject(subject.clone()), "Any", ALL)
                    .await
                    .unwrap_or_else(|error| panic!("{jwk_members}: {error}"));

                assert_eq!(validated[0].key, key, "{jwk_members}");
            }
        }
    }

    #[tokio::test]
    async fn a_jwk_proof_is_refused_for_a_configuration_binding_to_identifiers_only() {
        // Also when another configuration of the same issuer binds to a JWK.
        let error = mixed_credential_issuer()
            .validate_proofs_for_configuration(proofs(ProofKeyReference::Jwk).await, validator(), "BoundToDid", ALL)
            .await
            .unwrap_err();

        assert!(error.to_string().contains("does not bind to a JWK"), "{error}");
    }

    #[tokio::test]
    async fn a_kid_proof_is_valid_for_either_configuration_and_gives_its_key_identifier() {
        for credential_configuration_id in ["BoundToJwk", "BoundToDid"] {
            let validated = mixed_credential_issuer()
                .validate_proofs_for_configuration(
                    proofs(ProofKeyReference::Kid).await,
                    validator(),
                    credential_configuration_id,
                    ALL,
                )
                .await
                .unwrap();

            assert_eq!(validated.len(), 1);
            assert_eq!(validated[0].key, ProofKey::Kid(KID.to_string()));
        }
    }

    #[tokio::test]
    async fn proofs_for_an_unknown_configuration_are_refused() {
        let error = mixed_credential_issuer()
            .validate_proofs_for_configuration(proofs(ProofKeyReference::Kid).await, validator(), "Unknown", ALL)
            .await
            .unwrap_err();

        assert_eq!(error.to_string(), "Unknown Credential Configuration `Unknown`");
    }

    /// A JWT that names its key by `jwk`, with this `typ` and these claims, signed as a proof is.
    async fn jwk_jwt(typ: &str, claims: serde_json::Value) -> Proofs {
        let subject = TestSubject::new("did:test:123".to_string(), KID.to_string()).unwrap();
        let header = JwsHeader::new(JwsAlgorithm::EdDSA).with_typ(typ);
        let jwt = jwt::encode_with_jwk(Arc::new(subject), header, claims, "did:test")
            .await
            .unwrap();
        Proofs { jwt: vec![jwt] }
    }

    #[tokio::test]
    async fn a_proof_has_to_have_the_typ_of_a_key_proof() {
        let claims = serde_json::json!({ "aud": "https://credential-issuer.example.com", "iat": 1_701_960_444 });
        let credential_issuer = mixed_credential_issuer();

        for typ in ["openid4vci-proof+jwt", "application/openid4vci-proof+jwt"] {
            let validated = credential_issuer
                .validate_proofs_for_configuration(jwk_jwt(typ, claims.clone()).await, validator(), "BoundToJwk", ALL)
                .await;
            assert!(validated.is_ok(), "{typ}");
        }

        let error = credential_issuer
            .validate_proofs_for_configuration(jwk_jwt("JWT", claims).await, validator(), "BoundToJwk", ALL)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("not \"openid4vci-proof+jwt\""), "{error}");
    }

    #[tokio::test]
    async fn a_proof_has_to_have_an_iat() {
        let claims = serde_json::json!({ "aud": "https://credential-issuer.example.com" });

        let error = mixed_credential_issuer()
            .validate_proofs_for_configuration(
                jwk_jwt("openid4vci-proof+jwt", claims).await,
                validator(),
                "BoundToJwk",
                ALL,
            )
            .await
            .unwrap_err();

        assert_eq!(error.to_string(), "A key proof has to have an `iat`");
    }

    #[tokio::test]
    async fn a_proof_has_to_be_for_this_credential_issuer() {
        let credential_issuer = mixed_credential_issuer();
        let validate = |aud: Option<&str>| {
            let mut claims = serde_json::json!({ "iat": 1_701_960_444 });
            if let Some(aud) = aud {
                claims["aud"] = aud.into();
            }
            let credential_issuer = &credential_issuer;
            async move {
                credential_issuer
                    .validate_proofs_for_configuration(
                        jwk_jwt("openid4vci-proof+jwt", claims).await,
                        validator(),
                        "BoundToJwk",
                        ALL,
                    )
                    .await
            }
        };

        // The identifier is a URL here, so the two spellings of its root are the same.
        for aud in [
            "https://credential-issuer.example.com",
            "https://credential-issuer.example.com/",
        ] {
            assert!(validate(Some(aud)).await.is_ok(), "{aud}");
        }

        for aud in [
            Some("https://another-issuer.example.com"),
            Some("https://credential-issuer.example.com/tenant"),
            Some("not a URL"),
            None,
        ] {
            let error = validate(aud).await.unwrap_err();
            assert_eq!(
                error.to_string(),
                "The `aud` of a key proof has to be the Credential Issuer Identifier",
                "{aud:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_proof_names_its_key_in_one_header_only() {
        let credential_issuer = credential_issuer_listing(None);
        for algorithm in [JwsAlgorithm::EdDSA, JwsAlgorithm::MlDsa65] {
            let subject = wallet(algorithm).await;
            let validate = async |proofs: Proofs| {
                credential_issuer
                    .validate_proofs_for_configuration(proofs, Validator::Subject(subject.clone()), "Any", ALL)
                    .await
            };
            let jwk = serde_json::to_string(&jwk_of(&subject)).unwrap();

            // The controls: the same proofs with a `kid` only, and with a `jwk` only, are valid.
            assert!(validate(kid_proof(&subject, "", CLAIMS).await).await.is_ok());
            assert!(
                validate(jwk_proof(&subject, serde_json::json!({}), "").await)
                    .await
                    .is_ok()
            );

            // Each is signed correctly. A header that is there with the value `null` is there.
            for proofs in [
                kid_proof(&subject, &format!(r#","jwk":{jwk}"#), CLAIMS).await,
                kid_proof(&subject, r#","x5c":["MIIB"]"#, CLAIMS).await,
                kid_proof(&subject, r#","jwk":null"#, CLAIMS).await,
                kid_proof(&subject, r#","x5c":null"#, CLAIMS).await,
                jwk_proof(&subject, serde_json::json!({}), r#","kid":null"#).await,
                jwk_proof(&subject, serde_json::json!({}), r#","x5c":["MIIB"]"#).await,
                jwk_proof(&subject, serde_json::json!({}), r#","x5c":null"#).await,
            ] {
                let error = validate(proofs).await.unwrap_err();
                assert_eq!(
                    error.to_string(),
                    "A key proof has to name its key in one of `kid`, `jwk` and `x5c` only"
                );
            }

            // A proof that names its key by `x5c` alone has no key these functions verify with.
            let header = format!(r#"{{"alg":"{algorithm}","typ":"openid4vci-proof+jwt","x5c":["MIIB"]}}"#);
            let with_x5c_only = Proofs {
                jwt: vec![subject.sign_text(&header, CLAIMS).await.unwrap()],
            };
            let error = validate(with_x5c_only).await.unwrap_err();
            assert_eq!(error.to_string(), "No key identifier found in the header.");
        }
    }

    #[tokio::test]
    async fn a_proof_with_a_critical_extension_is_refused() {
        let credential_issuer = credential_issuer_listing(None);
        let subject = wallet(JwsAlgorithm::EdDSA).await;

        // Signed correctly, also with a `crit` that is `null`: a header type reads that as no member.
        for crit in [r#"["unsupported-extension"]"#, "[]", "null"] {
            let suffix = format!(r#","crit":{crit}"#);
            for proofs in [
                kid_proof(&subject, &suffix, CLAIMS).await,
                jwk_proof(&subject, serde_json::json!({}), &suffix).await,
            ] {
                let error = credential_issuer
                    .validate_proofs_for_configuration(proofs, Validator::Subject(subject.clone()), "Any", ALL)
                    .await
                    .unwrap_err();
                assert!(
                    error.to_string().contains("A JWT with a `crit` header is not accepted"),
                    "{crit}: {error}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_proof_with_a_member_name_twice_or_an_alg_that_is_no_string_is_refused() {
        let credential_issuer = credential_issuer_listing(None);
        let subject = wallet(JwsAlgorithm::EdDSA).await;
        let refusal = async |proofs: Proofs| {
            let for_configuration = credential_issuer
                .validate_proofs_for_configuration(proofs.clone(), Validator::Subject(subject.clone()), "Any", ALL)
                .await
                .unwrap_err()
                .to_string();
            let for_any = credential_issuer
                .validate_proofs(proofs, Validator::Subject(subject.clone()), ALL)
                .await
                .unwrap_err()
                .to_string();
            (for_configuration, for_any)
        };

        // Each is signed correctly.
        for (header_suffix, member) in [
            (format!(r#","kid":"{KID}""#), "kid"),
            (r#","kid":"did:test:456#key-1""#.to_string(), "kid"),
            (r#","typ":"openid4vci-proof+jwt""#.to_string(), "typ"),
            (r#","typ":"JWT""#.to_string(), "typ"),
            (r#","alg":"EdDSA""#.to_string(), "alg"),
            (r#","alg":"ES256""#.to_string(), "alg"),
        ] {
            let (for_configuration, for_any) = refusal(kid_proof(&subject, &header_suffix, CLAIMS).await).await;
            let expected = format!("duplicate member `{member}`");
            assert!(for_configuration.contains(&expected), "{for_configuration}");
            assert!(for_any.contains(&expected), "{for_any}");
        }
        for (payload, member) in [
            (
                r#"{"aud":"https://another-issuer.example.com","iat":1701960444,"aud":"https://credential-issuer.example.com"}"#,
                "aud",
            ),
            (
                r#"{"aud":"https://credential-issuer.example.com","iat":1701960444,"nonce":"a","nonce":"b"}"#,
                "nonce",
            ),
            (
                r#"{"aud":"https://credential-issuer.example.com","iat":1,"iat":1701960444}"#,
                "iat",
            ),
        ] {
            let (for_configuration, for_any) = refusal(kid_proof(&subject, "", payload).await).await;
            let expected = format!("duplicate member `{member}`");
            assert!(for_configuration.contains(&expected), "{for_configuration}");
            assert!(for_any.contains(&expected), "{for_any}");
        }

        let header = format!(r#"{{"alg":{{"EdDSA":null}},"typ":"openid4vci-proof+jwt","kid":"{KID}"}}"#);
        let with_an_alg_object = Proofs {
            jwt: vec![subject.sign_text(&header, CLAIMS).await.unwrap()],
        };
        let (for_configuration, for_any) = refusal(with_an_alg_object).await;
        assert_eq!(
            for_configuration,
            "The header of the JWT has no `alg` that is a string."
        );
        assert_eq!(for_any, "The header of the JWT has no `alg` that is a string.");
    }

    #[tokio::test]
    async fn a_proof_has_to_be_signed_with_an_algorithm_the_credential_issuer_accepts() {
        // Each proof is signed correctly, and the validator resolves the key that signed it.
        for (accepted, signed_with) in [
            (JwsAlgorithm::MlDsa65, JwsAlgorithm::EdDSA),
            (JwsAlgorithm::MlDsa65, JwsAlgorithm::ES256),
            (JwsAlgorithm::MlDsa87, JwsAlgorithm::MlDsa44),
            (JwsAlgorithm::EdDSA, JwsAlgorithm::MlDsa44),
            (JwsAlgorithm::EdDSA, JwsAlgorithm::ES256),
        ] {
            let subject = wallet(signed_with).await;
            let validator = || Validator::Subject(subject.clone());
            let kid_proof = kid_proof(&subject, "", CLAIMS).await;

            let error = credential_issuer_listing(None)
                .validate_proofs(kid_proof.clone(), validator(), &[accepted])
                .await
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("A JWT signed with {signed_with} is not accepted here.")
            );

            // Whatever the Credential Configuration lists: nothing, the algorithm of the proof, or both.
            let not_taken = format!("The Credential Configuration `Any` takes no key proof signed with {signed_with}");
            let mut proofs = vec![kid_proof];
            if jwt::JWK_ALGORITHMS.contains(&signed_with) {
                proofs.push(jwk_proof(&subject, serde_json::json!({}), "").await);
            }
            for listed in [
                None,
                Some(&[signed_with.as_str()][..]),
                Some(&[accepted.as_str(), signed_with.as_str()][..]),
            ] {
                for proofs in &proofs {
                    let error = credential_issuer_listing(listed)
                        .validate_proofs_for_configuration(proofs.clone(), validator(), "Any", &[accepted])
                        .await
                        .unwrap_err();
                    assert_eq!(error.to_string(), not_taken, "{listed:?}");

                    // No list, no algorithm: there is no default.
                    let error = credential_issuer_listing(listed)
                        .validate_proofs_for_configuration(proofs.clone(), validator(), "Any", &[])
                        .await
                        .unwrap_err();
                    assert_eq!(error.to_string(), not_taken, "{listed:?}");
                }

                // The control: accepted, and listed where there is a list, the proofs are valid.
                for proofs in &proofs {
                    let validated = credential_issuer_listing(listed)
                        .validate_proofs_for_configuration(proofs.clone(), validator(), "Any", &[accepted, signed_with])
                        .await;
                    assert!(validated.is_ok(), "{signed_with}, {listed:?}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_proof_has_to_be_signed_with_an_algorithm_the_configuration_lists() {
        let accepted = [JwsAlgorithm::EdDSA, JwsAlgorithm::ES256, JwsAlgorithm::MlDsa65];
        let listing_ed_dsa = credential_issuer_listing(Some(&["EdDSA"]));
        let listing_others = credential_issuer_listing(Some(&["ES256", "ML-DSA-65", "ML-DSA-87", "RS256"]));
        let subject = wallet(JwsAlgorithm::EdDSA).await;

        for proofs in [
            kid_proof(&subject, "", CLAIMS).await,
            jwk_proof(&subject, serde_json::json!({}), "").await,
        ] {
            let validated = listing_ed_dsa
                .validate_proofs_for_configuration(
                    proofs.clone(),
                    Validator::Subject(subject.clone()),
                    "Any",
                    &accepted,
                )
                .await;
            assert!(validated.is_ok());

            let error = listing_others
                .validate_proofs_for_configuration(proofs, Validator::Subject(subject.clone()), "Any", &accepted)
                .await
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "The Credential Configuration `Any` takes no key proof signed with EdDSA"
            );
        }
    }

    #[tokio::test]
    async fn a_configuration_with_an_empty_list_of_algorithms_for_jwt_proofs_takes_no_proof() {
        let accepted = [JwsAlgorithm::EdDSA, JwsAlgorithm::ES256];
        let subject = wallet(JwsAlgorithm::EdDSA).await;

        for proofs in [
            kid_proof(&subject, "", CLAIMS).await,
            jwk_proof(&subject, serde_json::json!({}), "").await,
        ] {
            // `"proof_types_supported": { "jwt": { "proof_signing_alg_values_supported": [] } }`
            let error = credential_issuer_listing(Some(&[]))
                .validate_proofs_for_configuration(
                    proofs.clone(),
                    Validator::Subject(subject.clone()),
                    "Any",
                    &accepted,
                )
                .await
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "The Credential Configuration `Any` takes no key proof signed with EdDSA"
            );

            // The control: without `jwt` in `proof_types_supported`, the algorithms the issuer accepts decide.
            let validated = credential_issuer_listing(None)
                .validate_proofs_for_configuration(proofs, Validator::Subject(subject.clone()), "Any", &accepted)
                .await;
            assert!(validated.is_ok());
        }
    }

    #[tokio::test]
    async fn a_proof_signed_with_a_shared_secret_or_an_unknown_algorithm_is_refused() {
        let subject = wallet(JwsAlgorithm::EdDSA).await;

        for alg in ["HS256", "none", "RS384", "Ed25519"] {
            let header = format!(r#"{{"alg":"{alg}","typ":"openid4vci-proof+jwt","kid":"{KID}"}}"#);
            let proofs = Proofs {
                jwt: vec![subject.sign_text(&header, CLAIMS).await.unwrap()],
            };

            for listed in [None, Some(&[alg][..])] {
                let error = credential_issuer_listing(listed)
                    .validate_proofs_for_configuration(proofs.clone(), Validator::Subject(subject.clone()), "Any", ALL)
                    .await
                    .unwrap_err();
                assert_eq!(
                    error.to_string(),
                    format!("The Credential Configuration `Any` takes no key proof signed with {alg}")
                );
            }
            let error = credential_issuer_listing(None)
                .validate_proofs(proofs, Validator::Subject(subject.clone()), ALL)
                .await
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("shared secret") || error == format!("Unsupported algorithm {alg}"),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn a_proof_is_verified_by_the_verifier_of_the_validator() {
        let credential_issuer = credential_issuer_listing(None);
        let wallet = wallet(JwsAlgorithm::EdDSA).await;
        // The issuer resolves the key of the wallet and verifies with a verifier of its own.
        let issuer = KeyStoreSubject::new("did:test:issuer", "key-1", JwsAlgorithm::EdDSA)
            .await
            .unwrap()
            .knowing(&wallet);
        let issuer = Arc::new(WithVerifier::new(issuer));

        let validated = credential_issuer
            .validate_proofs_for_configuration(
                kid_proof(&wallet, "", CLAIMS).await,
                Validator::Subject(issuer.clone()),
                "Any",
                ALL,
            )
            .await
            .unwrap();
        assert_eq!(validated[0].key, ProofKey::Kid(KID.to_string()));
        assert_eq!(issuer.verifier.count(), 1);

        let validated = credential_issuer
            .validate_proofs_for_configuration(
                jwk_proof(&wallet, serde_json::json!({}), "").await,
                Validator::Subject(issuer.clone()),
                "Any",
                ALL,
            )
            .await
            .unwrap();
        assert_eq!(validated[0].key, ProofKey::Jwk(Box::new(jwk_of(&wallet))));
        assert_eq!(issuer.verifier.count(), 2);

        let validated = credential_issuer
            .validate_proofs(
                kid_proof(&wallet, "", CLAIMS).await,
                Validator::Verifier(issuer.clone()),
                ALL,
            )
            .await;
        assert!(validated.is_ok());
        assert_eq!(issuer.verifier.count(), 3);
    }

    /// The `kid` proof a wallet with a key for `algorithm` builds.
    async fn kid_proof_signed_with(algorithm: JwsAlgorithm) -> (Arc<KeyStoreSubject>, Proofs) {
        let subject = wallet(algorithm).await;
        let Proof::Jwt { jwt } = Proof::builder()
            .proof_type(ProofType::Jwt)
            .algorithm(algorithm)
            .signer(subject.clone())
            .subject_syntax_type("did:test")
            .aud("https://credential-issuer.example.com")
            .iat(1_701_960_444)
            .nonce("LarRGSbmUPYtRYO6BQ4yn8")
            .build()
            .await
            .unwrap();
        (subject, Proofs { jwt: vec![jwt] })
    }

    #[tokio::test]
    async fn a_kid_proof_signed_with_ml_dsa_is_valid_for_a_configuration_taking_it() {
        for algorithm in [JwsAlgorithm::MlDsa44, JwsAlgorithm::MlDsa65, JwsAlgorithm::MlDsa87] {
            let (subject, proofs) = kid_proof_signed_with(algorithm).await;
            let header = serde_json::to_value(jwt::decode_header(&proofs.jwt[0]).unwrap()).unwrap();
            assert_eq!(
                header,
                serde_json::json!({ "alg": algorithm.as_str(), "typ": "openid4vci-proof+jwt", "kid": KID })
            );
            let accepted = [JwsAlgorithm::EdDSA, algorithm];

            // The issuer resolves the key the `kid` names, here with the wallet's subject.
            let validated = credential_issuer_listing(Some(&["EdDSA", algorithm.as_str()]))
                .validate_proofs_for_configuration(
                    proofs.clone(),
                    Validator::Subject(subject.clone()),
                    "Any",
                    &accepted,
                )
                .await
                .unwrap();
            assert_eq!(validated.len(), 1, "{algorithm}");
            assert_eq!(validated[0].key, ProofKey::Kid(KID.to_string()));
            assert_eq!(
                validated[0].proof_of_possession.nonce.as_deref(),
                Some("LarRGSbmUPYtRYO6BQ4yn8")
            );

            // For a configuration that lists none, what the issuer accepts decides.
            let validated = credential_issuer_listing(None)
                .validate_proofs_for_configuration(
                    proofs.clone(),
                    Validator::Subject(subject.clone()),
                    "Any",
                    &accepted,
                )
                .await;
            assert!(validated.is_ok(), "{algorithm}");

            let error = credential_issuer_listing(Some(&["EdDSA", "ES256"]))
                .validate_proofs_for_configuration(proofs, Validator::Subject(subject), "Any", &accepted)
                .await
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("The Credential Configuration `Any` takes no key proof signed with {algorithm}")
            );
        }
    }

    #[tokio::test]
    async fn a_kid_proof_with_an_ml_dsa_signature_of_another_key_or_algorithm_is_refused() {
        let (subject, proofs) = kid_proof_signed_with(JwsAlgorithm::MlDsa65).await;
        let (another_subject, _) = kid_proof_signed_with(JwsAlgorithm::MlDsa65).await;
        let (es256_subject, _) = kid_proof_signed_with(JwsAlgorithm::ES256).await;
        let credential_issuer = credential_issuer_listing(Some(&["ES256", "ML-DSA-65"]));
        let validate = async |proofs: Proofs, subject: &Arc<KeyStoreSubject>| {
            credential_issuer
                .validate_proofs_for_configuration(proofs, Validator::Subject(subject.clone()), "Any", ALL)
                .await
        };
        // A proof `subject` signs with its key, over a header that names `claimed` as the algorithm.
        let claiming = async |subject: &KeyStoreSubject, claimed: &str| {
            let header = serde_json::json!({ "alg": claimed, "typ": "openid4vci-proof+jwt", "kid": KID });
            let claims = serde_json::json!({ "aud": "https://credential-issuer.example.com", "iat": 1_701_960_444 });
            Proofs {
                jwt: vec![subject.sign_as_is(&header, &claims).await.unwrap()],
            }
        };

        // The controls, the proofs signed this way among them.
        assert!(validate(proofs.clone(), &subject).await.is_ok());
        assert!(validate(claiming(&subject, "ML-DSA-65").await, &subject).await.is_ok());
        assert!(
            validate(claiming(&es256_subject, "ES256").await, &es256_subject)
                .await
                .is_ok()
        );

        // The key the `kid` names is another one.
        let error = validate(proofs.clone(), &another_subject).await.unwrap_err();
        assert!(error.to_string().contains("signature verification failed"), "{error}");

        // An ML-DSA signature under `alg: ES256` and an ES256 signature under `alg: ML-DSA-65`: the key that signed
        // is no key of the algorithm, and the key of the algorithm did not sign.
        let ml_dsa_as_es256 = claiming(&subject, "ES256").await;
        let es256_as_ml_dsa = claiming(&es256_subject, "ML-DSA-65").await;
        let refusal = async |proofs: &Proofs, subject: &Arc<KeyStoreSubject>| {
            validate(proofs.clone(), subject).await.unwrap_err().to_string()
        };
        assert_eq!(
            refusal(&ml_dsa_as_es256, &subject).await,
            "The key is not one ES256 signs with."
        );
        assert_eq!(
            refusal(&es256_as_ml_dsa, &es256_subject).await,
            "The key is not one ML-DSA-65 signs with."
        );
        for (proofs, subject) in [(&ml_dsa_as_es256, &es256_subject), (&es256_as_ml_dsa, &subject)] {
            let error = refusal(proofs, subject).await;
            assert!(error.contains("signature"), "{error}");
        }
    }

    /// The `jwk` proof a wallet with a key for `algorithm` builds.
    async fn jwk_proof_signed_with(algorithm: JwsAlgorithm) -> (Arc<KeyStoreSubject>, Proofs) {
        let subject = wallet(algorithm).await;
        let Proof::Jwt { jwt } = Proof::builder()
            .proof_type(ProofType::Jwt)
            .algorithm(algorithm)
            .signer(subject.clone())
            .subject_syntax_type("did:test")
            .key_reference(ProofKeyReference::Jwk)
            .aud("https://credential-issuer.example.com")
            .iat(1_701_960_444)
            .nonce("LarRGSbmUPYtRYO6BQ4yn8")
            .build()
            .await
            .unwrap();
        (subject, Proofs { jwt: vec![jwt] })
    }

    /// A wallet whose key is an ML-DSA key proves it by value: the proof carries the `AKP` key (RFC 9964), and the
    /// Credential Issuer needs no way to resolve it.
    #[tokio::test]
    async fn a_jwk_proof_signed_with_ml_dsa_is_valid_for_a_configuration_taking_it() {
        for algorithm in ML_DSA {
            let (subject, proofs) = jwk_proof_signed_with(algorithm).await;
            let key = jwk_of(&subject);
            let header = serde_json::to_value(jwt::decode_header(&proofs.jwt[0]).unwrap()).unwrap();
            assert_eq!(
                header,
                serde_json::json!({
                    "alg": algorithm.as_str(),
                    "typ": "openid4vci-proof+jwt",
                    "jwk": { "kty": "AKP", "alg": algorithm.as_str(), "pub": key.pub_key().unwrap() }
                })
            );
            let accepted = [JwsAlgorithm::EdDSA, algorithm];
            let validate = async |listed: Option<&[&str]>, accepted: &[JwsAlgorithm]| {
                credential_issuer_listing(listed)
                    .validate_proofs_for_configuration(proofs.clone(), validator(), "Any", accepted)
                    .await
            };

            // The validator resolves no key of the wallet: the proof is verified with the key it carries.
            let validated = validate(Some(&["EdDSA", algorithm.as_str()]), &accepted).await.unwrap();
            assert_eq!(validated.len(), 1, "{algorithm}");
            assert_eq!(validated[0].key, ProofKey::Jwk(Box::new(key.clone())));
            assert_eq!(
                validated[0].proof_of_possession.nonce.as_deref(),
                Some("LarRGSbmUPYtRYO6BQ4yn8")
            );
            // The same key every time, with the thumbprint of the key the wallet holds.
            let ProofKey::Jwk(proof_key) = &validated[0].key else {
                unreachable!()
            };
            assert_eq!(
                proof_key.thumbprint_sha256().unwrap(),
                subject.public_jwk().thumbprint_sha256().unwrap()
            );

            // For a configuration that lists none, what the issuer accepts decides.
            assert!(validate(None, &accepted).await.is_ok(), "{algorithm}");

            // Not listed by the configuration, or not accepted by the issuer: EdDSA and ES256 only, the other
            // parameter sets only, or nothing.
            let not_taken = format!("The Credential Configuration `Any` takes no key proof signed with {algorithm}");
            let others: Vec<JwsAlgorithm> = ALL.iter().copied().filter(|other| *other != algorithm).collect();
            let other_names: Vec<&str> = others.iter().map(|other| other.as_str()).collect();
            for (listed, accepted) in [
                (Some(&["EdDSA", "ES256"][..]), &accepted[..]),
                (Some(&other_names[..]), ALL),
                (Some(&[][..]), ALL),
                (
                    Some(&[algorithm.as_str()][..]),
                    &[JwsAlgorithm::EdDSA, JwsAlgorithm::ES256][..],
                ),
                (Some(&[algorithm.as_str()][..]), &others[..]),
                (None, &others[..]),
                (None, &[][..]),
            ] {
                let error = validate(listed, accepted).await.unwrap_err();
                assert_eq!(error.to_string(), not_taken, "{listed:?}, {accepted:?}");
            }

            // A configuration that binds to identifiers only takes no `jwk` proof, whatever its algorithm.
            let error = credential_issuer_binding(&[("Any", &["did:test"])])
                .validate_proofs_for_configuration(proofs.clone(), validator(), "Any", &accepted)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("does not bind to a JWK"), "{error}");

            // `validate_proofs` is for `kid` proofs.
            let error = credential_issuer_listing(None)
                .validate_proofs(proofs.clone(), validator(), &accepted)
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), "No key identifier found in the header.");
        }
    }

    #[tokio::test]
    async fn a_jwk_proof_with_an_ml_dsa_key_that_is_not_of_its_algorithm_is_refused() {
        let credential_issuer = credential_issuer_listing(None);
        let classical = wallet(JwsAlgorithm::EdDSA).await;
        let classical_key = serde_json::to_value(jwk_of(&classical)).unwrap();

        for (index, algorithm) in ML_DSA.into_iter().enumerate() {
            let subject = wallet(algorithm).await;
            let another_set = ML_DSA[(index + 1) % ML_DSA.len()];
            let key_of_another_set = jwk_of(wallet(another_set).await.as_ref());
            // The issuer verifies with a verifier that counts: a key that is refused never reaches it.
            let issuer = KeyStoreSubject::new("did:test:issuer", "key-1", JwsAlgorithm::EdDSA)
                .await
                .unwrap();
            let issuer = Arc::new(WithVerifier::new(issuer));
            let refusal = async |subject: &KeyStoreSubject, jwk_members: serde_json::Value| {
                credential_issuer
                    .validate_proofs_for_configuration(
                        jwk_proof(subject, jwk_members.clone(), "").await,
                        Validator::Subject(issuer.clone()),
                        "Any",
                        ALL,
                    )
                    .await
                    .err()
                    .unwrap_or_else(|| panic!("{algorithm}: a proof with {jwk_members} in its key is valid"))
                    .to_string()
            };

            // The control: the same proof with the key as it is.
            let valid = credential_issuer
                .validate_proofs_for_configuration(
                    jwk_proof(&subject, serde_json::json!({}), "").await,
                    Validator::Subject(issuer.clone()),
                    "Any",
                    ALL,
                )
                .await;
            assert!(valid.is_ok(), "{algorithm}");
            assert_eq!(issuer.verifier.count(), 1);

            // Each proof is signed correctly by the key whose `pub` it carries, or started from.
            let public_key = jwk_of(&subject).pub_key().unwrap().to_string();
            let not_of_the_algorithm = format!("The `jwk` in the header is not a key {algorithm} signs with");
            for jwk_members in [
                // An `AKP` key is one of the parameter set its `alg` names (RFC 9964, Section 3).
                serde_json::json!({ "alg": another_set.as_str() }),
                serde_json::json!({ "alg": "ES256" }),
                serde_json::json!({ "alg": null }),
                // Three bytes short and three bytes long, and a key of another parameter set under this `alg`.
                serde_json::json!({ "pub": &public_key[4..] }),
                serde_json::json!({ "pub": format!("AAAA{public_key}") }),
                serde_json::json!({ "pub": key_of_another_set.pub_key().unwrap() }),
                serde_json::json!({ "pub": "" }),
                // The key of another parameter set as it is.
                serde_json::to_value(&key_of_another_set).unwrap(),
                // Another type of key, also with what an `AKP` key has.
                serde_json::json!({ "kty": "OKP" }),
                classical_key.clone(),
            ] {
                assert_eq!(refusal(&subject, jwk_members).await, not_of_the_algorithm);
            }
            // An `AKP` key in a proof signed with EdDSA.
            assert_eq!(
                refusal(&classical, serde_json::to_value(jwk_of(&subject)).unwrap()).await,
                "The `jwk` in the header is not a key EdDSA signs with"
            );
            // The seed of the key (RFC 9964, Section 4).
            assert_eq!(
                refusal(
                    &subject,
                    serde_json::json!({ "priv": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" })
                )
                .await,
                "The `jwk` in the header holds a private key."
            );

            assert_eq!(issuer.verifier.count(), 1);
        }
    }

    #[tokio::test]
    async fn a_jwk_proof_signed_with_ml_dsa_that_is_tampered_with_is_refused() {
        let credential_issuer = credential_issuer_listing(None);
        for algorithm in ML_DSA {
            let subject = wallet(algorithm).await;
            let another = KeyStoreSubject::new("did:test:456", "key-1", algorithm).await.unwrap();
            let validate = async |jwt: String| {
                credential_issuer
                    .validate_proofs_for_configuration(Proofs { jwt: vec![jwt] }, validator(), "Any", ALL)
                    .await
            };
            let refused = async |jwt: String| {
                let error = validate(jwt).await.unwrap_err().to_string();
                assert!(error.contains("signature verification failed"), "{algorithm}: {error}");
            };
            let header = format!(
                r#"{{"alg":"{algorithm}","typ":"openid4vci-proof+jwt","jwk":{}}}"#,
                serde_json::to_string(&jwk_of(&subject)).unwrap()
            );
            let jwt = subject.sign_text(&header, CLAIMS).await.unwrap();
            assert!(validate(jwt.clone()).await.is_ok());
            let [header_part, payload_part, signature]: [&str; 3] =
                jwt.split('.').collect::<Vec<_>>().try_into().unwrap();

            // The signature of the proof over another payload: a later `iat`.
            let later = r#"{"aud":"https://credential-issuer.example.com","iat":1701960445}"#;
            let over_another_payload = subject.sign_text(&header, later).await.unwrap();
            let another_payload_part = over_another_payload.split('.').nth(1).unwrap();
            assert_ne!(another_payload_part, payload_part);
            refused([header_part, another_payload_part, signature].join(".")).await;

            // A signature whose first character, and so its first byte, is another.
            let first = if signature.starts_with('A') { "B" } else { "A" };
            refused([header_part, payload_part, &format!("{first}{}", &signature[1..])].join(".")).await;

            // Signed by another key of the algorithm than the one the proof carries.
            refused(another.sign_text(&header, CLAIMS).await.unwrap()).await;
        }
    }

    /// `validate_proofs` is for `kid` proofs, whatever the issuer binds to.
    #[tokio::test]
    async fn validate_proofs_takes_kid_proofs_only() {
        let credential_issuer = mixed_credential_issuer();

        let validated = credential_issuer
            .validate_proofs(proofs(ProofKeyReference::Kid).await, validator(), ALL)
            .await
            .unwrap();
        assert_eq!(validated.len(), 1);

        let error = credential_issuer
            .validate_proofs(proofs(ProofKeyReference::Jwk).await, validator(), ALL)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "No key identifier found in the header.");
    }
}
