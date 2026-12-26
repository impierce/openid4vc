use super::claims::{ClaimsContext, DcqlClaimsError, validate_claims, validate_mdoc_claims};
use super::meta::{MetaContext, MetaError, validate_meta};
use nutype::nutype;
use oid4vc_core::{
    claim_path_pointer::{ClaimPathPointer, ClaimValues},
    utils::predicates::not_empty,
};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use std::collections::HashSet;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DcqlQueryError {
    #[error("Duplicate credential ID '{0}' found at index {1}")]
    DuplicateCredentialId(String, usize),
    #[error("Credential set options cannot be empty")]
    EmptyCredentialSetOptions,
    #[error("Credential set option cannot be empty at option index {0}")]
    EmptyCredentialSetOption(usize),
    #[error("Unknown credential query ID '{0}' in credential set option {1}")]
    UnknownCredentialQueryId(String, usize),
    #[error("Meta validation failed: {0}")]
    MetaError(#[from] MetaError),
    #[error("Claims validation failed: {0}")]
    ClaimsError(#[from] DcqlClaimsError),
}

#[nutype(
    validate(not_empty, predicate = valid_credential_query_id),
    derive(Debug, Clone, PartialEq, Serialize, Deserialize, Hash, Eq, Display, AsRef, FromStr)
)]
pub struct CredentialQueryId(String);

fn valid_credential_query_id(s: &str) -> bool {
    s.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '-')
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
pub struct DcqlQuery {
    pub credentials: Vec<CredentialQuery>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_sets: Option<Vec<CredentialSetQuery>>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
pub struct CredentialQuery {
    pub id: CredentialQueryId,
    pub format: Format,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub multiple: Option<bool>,
    pub meta: MetaTypes,
    #[serde(skip_serializing_if = "Option::is_none")]
    // TODO: Create nutype to create a new type with non-empty predicate. As ref see CredentialQueryId above.
    pub trusted_authorities: Option<Vec<TrustedAuthority>>,
    #[serde(default = "default_as_true", skip_serializing_if = "Option::is_none")]
    pub require_cryptographic_holder_binding: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<Vec<ClaimQuery>>,
    // TODO Create nutype to create a new type with non-empty predicate. As ref see CredentialQueryId above.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_sets: Option<Vec<Vec<String>>>,
}

fn default_as_true() -> Option<bool> {
    Some(true)
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Clone)]
#[serde(untagged)]
pub enum MetaTypes {
    W3CFormatMeta { type_values: Vec<Vec<String>> },
    SdJwtMeta { vct_values: Vec<String> },
    MsoMdocMeta { doctype_value: String },
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Clone)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    LdpVc,
    JwtVcJson,
    #[serde(rename = "dc+sd-jwt")]
    DcSdJwt,
    #[serde(rename = "vc+sd-jwt")]
    VcSdJwt,
    MsoMdoc,
}

impl DcqlQuery {
    #[tracing::instrument(level = "debug", err, skip(self))]
    pub fn validate_all(&self) -> Result<(), DcqlQueryError> {
        tracing::debug!(
            credential_count = self.credentials.len(),
            has_sets = self.credential_sets.is_some(),
            "Validating DCQL query"
        );
        // Check for duplicate credential IDs as the same id must not be present in the Authorization Request more than once.
        let mut seen_ids = HashSet::new();
        for (index, credential) in self.credentials.iter().enumerate() {
            if !seen_ids.insert(&credential.id) {
                return Err(DcqlQueryError::DuplicateCredentialId(credential.id.to_string(), index));
            }
        }
        for credential in &self.credentials {
            credential.validate_all()?;
        }

        if let Some(credential_sets) = &self.credential_sets {
            self.validate_credential_sets(credential_sets)?;
        }

        tracing::debug!("DCQL query validation passed");
        Ok(())
    }

    fn validate_credential_sets(&self, credential_sets: &[CredentialSetQuery]) -> Result<(), DcqlQueryError> {
        let credential_ids: HashSet<&CredentialQueryId> = self.credentials.iter().map(|cred| &cred.id).collect();

        for credential_set in credential_sets.iter() {
            self.validate_single_credential_set(credential_set, &credential_ids)?;
        }

        Ok(())
    }

    fn validate_single_credential_set(
        &self,
        credential_set: &CredentialSetQuery,
        credential_query_ids: &HashSet<&CredentialQueryId>,
    ) -> Result<(), DcqlQueryError> {
        // Validate that the options field in credential_set is not empty (as a whole).
        if credential_set.options.is_empty() {
            return Err(DcqlQueryError::EmptyCredentialSetOptions);
        }

        // Validate that each option in credential_set is not empty.
        for (option_index, option) in credential_set.options.iter().enumerate() {
            if option.is_empty() {
                return Err(DcqlQueryError::EmptyCredentialSetOption(option_index));
            }

            // Validate that each credential ID in the option exists in the credential arrays.
            for credential_query_id in option {
                if !credential_query_ids.contains(&credential_query_id) {
                    return Err(DcqlQueryError::UnknownCredentialQueryId(
                        credential_query_id.to_string(),
                        option_index,
                    ));
                }
            }
        }

        Ok(())
    }
}

impl CredentialQuery {
    pub fn validate_all(&self) -> Result<(), DcqlQueryError> {
        tracing::debug!(
            credential_id = %self.id,
            format = ?self.format,
            has_claims = self.claims.is_some(),
            has_claim_sets = self.claim_sets.is_some(),
            "Validating credential query in DCQL"
        );
        let meta_ctx = MetaContext { format: &self.format };

        validate_meta(&self.meta, &meta_ctx)?;

        let claims_ctx = ClaimsContext {
            claim_sets: &self.claim_sets,
        };

        let claims = self.claims.as_deref().unwrap_or(&[]);
        validate_claims(claims, &claims_ctx)?;
        if self.format == Format::MsoMdoc {
            validate_mdoc_claims(claims)?;
        }

        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
pub struct CredentialSetQuery {
    pub options: Vec<Vec<CredentialQueryId>>,
    #[serde(default = "default_as_true", skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
}

/// A Trusted Authorities Query: an authority or trust framework that certifies the issuers the verifier accepts
/// (OID4VP 1.0, §6.1.1).
#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
pub struct TrustedAuthority {
    #[serde(rename = "type")]
    pub type_: TrustedAuthorityType,
    pub values: TrustedAuthorityValues,
}

/// The `type` of a [`TrustedAuthority`]. Strings other than the types OID4VP 1.0 defines are kept in
/// [`Other`](Self::Other).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub enum TrustedAuthorityType {
    /// `aki`: the KeyIdentifier of an AuthorityKeyIdentifier (RFC 5280, §4.2.1.1) of a certificate in the
    /// credential's X.509 chain, base64url-encoded.
    Aki,
    /// `etsi_tl`: the identifier of an ETSI TS 119 612 Trusted List.
    EtsiTl,
    /// `openid_federation`: the Entity Identifier of an entity in an OpenID Federation, usually a Trust Anchor.
    OpenidFederation,
    /// A type OID4VP 1.0 does not define.
    Other(String),
}

impl From<String> for TrustedAuthorityType {
    fn from(type_: String) -> Self {
        match type_.as_str() {
            "aki" => Self::Aki,
            "etsi_tl" => Self::EtsiTl,
            "openid_federation" => Self::OpenidFederation,
            _ => Self::Other(type_),
        }
    }
}

impl From<TrustedAuthorityType> for String {
    fn from(type_: TrustedAuthorityType) -> Self {
        match type_ {
            TrustedAuthorityType::Aki => "aki".to_owned(),
            TrustedAuthorityType::EtsiTl => "etsi_tl".to_owned(),
            TrustedAuthorityType::OpenidFederation => "openid_federation".to_owned(),
            TrustedAuthorityType::Other(type_) => type_,
        }
    }
}

/// The `values` of a [`TrustedAuthority`]: a non-empty list whose meaning depends on its type.
#[nutype(
    validate(predicate = not_empty),
    derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize, AsRef)
)]
pub struct TrustedAuthorityValues(Vec<String>);

#[skip_serializing_none]
#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
pub struct ClaimQuery {
    // TODO: Use nutype for id, see CredentialQueryId as reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub path: ClaimPathPointer,
    pub values: Option<ClaimValues>,
    /// For `mso_mdoc` only: whether the Verifier intends to keep the data element longer than it needs it for this
    /// transaction (`IntentToRetain` of ISO/IEC 18013-5; OID4VP 1.0, Appendix B.2.4). `None` makes no statement.
    pub intent_to_retain: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use oid4vc_core::claim_path_pointer::{ClaimPathElement, ClaimPathPointer, ClaimValue, ClaimValues};
    use serde_json::from_str;
    use std::sync::LazyLock;
    // OID4VP Credential Test Examples from
    // https://github.com/openid/OpenID4VP/tree/main/1.0/examples/query_lang

    fn test_credential_query_id(id: &str) -> CredentialQueryId {
        CredentialQueryId::try_new(id).unwrap()
    }

    fn test_claim_path(elements: Vec<ClaimPathElement>) -> ClaimPathPointer {
        ClaimPathPointer::try_new(elements).unwrap()
    }

    fn test_claim_values(values: Vec<ClaimValue>) -> ClaimValues {
        ClaimValues::try_new(values).unwrap()
    }

    /// OID4VP 1.0, Appendix B.2.4.
    #[test]
    fn intent_to_retain_is_kept() {
        for (claim, intent_to_retain) in [
            (r#"{"path":["org.iso.18013.5.1","portrait"]}"#, None),
            (
                r#"{"path":["org.iso.18013.5.1","portrait"],"intent_to_retain":true}"#,
                Some(true),
            ),
            (
                r#"{"path":["org.iso.18013.5.1","portrait"],"intent_to_retain":false}"#,
                Some(false),
            ),
        ] {
            let query: ClaimQuery = from_str(claim).unwrap();
            assert_eq!(query.intent_to_retain, intent_to_retain);
            assert_eq!(serde_json::to_string(&query).unwrap(), claim);
        }
    }

    #[test]
    fn test_oid4vp_example_simple_mdoc() {
        assert_eq!(
            DcqlQuery {
                credentials: vec![CredentialQuery {
                    id: test_credential_query_id("my_credential"),
                    format: Format::MsoMdoc,
                    multiple: None,
                    meta: MetaTypes::MsoMdocMeta {
                        doctype_value: "org.iso.7367.1.mVRC".to_string()
                    },
                    trusted_authorities: None,
                    require_cryptographic_holder_binding: Some(true),
                    claims: Some(vec![
                        ClaimQuery {
                            id: None,
                            path: test_claim_path(vec![
                                ClaimPathElement::String("org.iso.7367.1".to_string()),
                                ClaimPathElement::String("vehicle_holder".to_string())
                            ]),
                            values: None,
                            intent_to_retain: None,
                        },
                        ClaimQuery {
                            id: None,
                            path: test_claim_path(vec![
                                ClaimPathElement::String("org.iso.18013.5.1".to_string()),
                                ClaimPathElement::String("first_name".to_string())
                            ]),
                            values: None,
                            intent_to_retain: None,
                        }
                    ]),
                    claim_sets: None
                }],
                credential_sets: None
            },
            from_str::<DcqlQuery>(include_str!("../../tests/examples/query_lang/simple_mdoc.json")).unwrap()
        );
    }

    #[test]
    fn test_oid4vp_example_simple_json() {
        assert_eq!(
            DcqlQuery {
                credentials: vec![CredentialQuery {
                    id: test_credential_query_id("my_credential"),
                    format: Format::DcSdJwt,
                    multiple: None,
                    meta: MetaTypes::SdJwtMeta {
                        vct_values: vec!["https://credentials.example.com/identity_credential".to_string()]
                    },
                    trusted_authorities: None,
                    require_cryptographic_holder_binding: Some(true),
                    claims: Some(vec![
                        ClaimQuery {
                            id: None,
                            path: test_claim_path(vec![ClaimPathElement::String("last_name".to_string())]),
                            values: None,
                            intent_to_retain: None,
                        },
                        ClaimQuery {
                            id: None,
                            path: test_claim_path(vec![ClaimPathElement::String("first_name".to_string())]),
                            values: None,
                            intent_to_retain: None,
                        },
                        ClaimQuery {
                            id: None,
                            path: test_claim_path(vec![
                                ClaimPathElement::String("address".to_string()),
                                ClaimPathElement::String("street_address".to_string())
                            ]),
                            values: None,
                            intent_to_retain: None,
                        }
                    ]),
                    claim_sets: None
                }],
                credential_sets: None
            },
            from_str::<DcqlQuery>(include_str!("../../tests/examples/query_lang/simple.json")).unwrap()
        );
    }

    #[test]
    fn test_oid4vp_examples_value_matching_json() {
        assert_eq!(
            DcqlQuery {
                credentials: vec![CredentialQuery {
                    id: test_credential_query_id("my_credential"),
                    format: Format::DcSdJwt,
                    multiple: None,
                    meta: MetaTypes::SdJwtMeta {
                        vct_values: vec!["https://credentials.example.com/identity_credential".to_string()]
                    },
                    trusted_authorities: None,
                    require_cryptographic_holder_binding: Some(true),
                    claims: Some(vec![
                        ClaimQuery {
                            id: None,
                            path: test_claim_path(vec![ClaimPathElement::String("last_name".to_string())]),
                            values: Some(test_claim_values(vec![ClaimValue::String("Doe".to_string())])),
                            intent_to_retain: None,
                        },
                        ClaimQuery {
                            id: None,
                            path: test_claim_path(vec![ClaimPathElement::String("first_name".to_string())]),
                            values: None,
                            intent_to_retain: None,
                        },
                        ClaimQuery {
                            id: None,
                            path: test_claim_path(vec![
                                ClaimPathElement::String("address".to_string()),
                                ClaimPathElement::String("street_address".to_string())
                            ]),
                            values: None,
                            intent_to_retain: None,
                        },
                        ClaimQuery {
                            id: None,
                            path: test_claim_path(vec![ClaimPathElement::String("postal_code".to_string())]),
                            values: Some(test_claim_values(vec![
                                ClaimValue::String("90210".to_string()),
                                ClaimValue::String("90211".to_string())
                            ])),
                            intent_to_retain: None,
                        },
                    ]),
                    claim_sets: None
                }],
                credential_sets: None
            },
            from_str::<DcqlQuery>(include_str!(
                "../../tests/examples/query_lang/value_matching_simple.json"
            ))
            .unwrap()
        );
    }

    #[test]
    fn test_oid4vp_example_claims_alternatives_json() {
        assert_eq!(
            DcqlQuery {
                credentials: vec![CredentialQuery {
                    id: test_credential_query_id("pid"),
                    format: Format::DcSdJwt,
                    multiple: None,
                    meta: MetaTypes::SdJwtMeta {
                        vct_values: vec!["https://credentials.example.com/identity_credential".to_string()]
                    },
                    trusted_authorities: None,
                    require_cryptographic_holder_binding: Some(true),
                    claims: Some(vec![
                        ClaimQuery {
                            id: Some("a".to_string()),
                            path: test_claim_path(vec![ClaimPathElement::String("last_name".to_string())]),
                            values: None,
                            intent_to_retain: None,
                        },
                        ClaimQuery {
                            id: Some("b".to_string()),
                            path: test_claim_path(vec![ClaimPathElement::String("postal_code".to_string())]),
                            values: None,
                            intent_to_retain: None,
                        },
                        ClaimQuery {
                            id: Some("c".to_string()),
                            path: test_claim_path(vec![ClaimPathElement::String("locality".to_string())]),
                            values: None,
                            intent_to_retain: None,
                        },
                        ClaimQuery {
                            id: Some("d".to_string()),
                            path: test_claim_path(vec![ClaimPathElement::String("region".to_string())]),
                            values: None,
                            intent_to_retain: None,
                        },
                        ClaimQuery {
                            id: Some("e".to_string()),
                            path: test_claim_path(vec![ClaimPathElement::String("date_of_birth".to_string())]),
                            values: None,
                            intent_to_retain: None,
                        },
                    ]),
                    claim_sets: Some(vec![
                        vec!["a".to_string(), "c".to_string(), "d".to_string(), "e".to_string()],
                        vec!["a".to_string(), "b".to_string(), "e".to_string()]
                    ]),
                }],
                credential_sets: None
            },
            from_str::<DcqlQuery>(include_str!("../../tests/examples/query_lang/claims_alternatives.json")).unwrap()
        );
    }
    #[test]
    fn test_oid4vp_example_multi_credentials_json() {
        assert_eq!(
            DcqlQuery {
                credentials: vec![
                    CredentialQuery {
                        id: test_credential_query_id("pid"),
                        format: Format::DcSdJwt,
                        multiple: None,
                        meta: MetaTypes::SdJwtMeta {
                            vct_values: vec!["https://credentials.example.com/identity_credential".to_string()]
                        },
                        trusted_authorities: None,
                        require_cryptographic_holder_binding: Some(true),
                        claims: Some(vec![
                            ClaimQuery {
                                id: None,
                                path: test_claim_path(vec![ClaimPathElement::String("given_name".to_string())]),
                                values: None,
                                intent_to_retain: None,
                            },
                            ClaimQuery {
                                id: None,
                                path: test_claim_path(vec![ClaimPathElement::String("family_name".to_string())]),
                                values: None,
                                intent_to_retain: None,
                            },
                            ClaimQuery {
                                id: None,
                                path: test_claim_path(vec![
                                    ClaimPathElement::String("address".to_string()),
                                    ClaimPathElement::String("street_address".to_string())
                                ]),
                                values: None,
                                intent_to_retain: None,
                            }
                        ]),
                        claim_sets: None
                    },
                    CredentialQuery {
                        id: test_credential_query_id("mdl"),
                        format: Format::MsoMdoc,
                        multiple: None,
                        meta: MetaTypes::MsoMdocMeta {
                            doctype_value: "org.iso.7367.1.mVRC".to_string(),
                        },
                        trusted_authorities: None,
                        require_cryptographic_holder_binding: Some(true),
                        claims: Some(vec![
                            ClaimQuery {
                                id: None,
                                path: test_claim_path(vec![
                                    ClaimPathElement::String("org.iso.7367.1".to_string()),
                                    ClaimPathElement::String("vehicle_holder".to_string())
                                ]),
                                values: None,
                                intent_to_retain: None,
                            },
                            ClaimQuery {
                                id: None,
                                path: test_claim_path(vec![
                                    ClaimPathElement::String("org.iso.18013.5.1".to_string()),
                                    ClaimPathElement::String("first_name".to_string())
                                ]),
                                values: None,
                                intent_to_retain: None,
                            }
                        ]),
                        claim_sets: None
                    }
                ],

                credential_sets: None
            },
            from_str::<DcqlQuery>(include_str!("../../tests/examples/query_lang/multi_credentials.json")).unwrap()
        );
    }

    #[test]
    fn test_oid4vp_example_complex_mdoc() {
        assert_eq!(
            DcqlQuery {
                credentials: vec![
                    CredentialQuery {
                        id: test_credential_query_id("mdl-id"),
                        format: Format::MsoMdoc,
                        multiple: None,
                        meta: MetaTypes::MsoMdocMeta {
                            doctype_value: "org.iso.18013.5.1.mDL".to_string(),
                        },
                        trusted_authorities: None,
                        require_cryptographic_holder_binding: Some(true),
                        claims: Some(vec![
                            ClaimQuery {
                                id: Some("given_name".to_string()),
                                path: test_claim_path(vec![
                                    ClaimPathElement::String("org.iso.18013.5.1".to_string()),
                                    ClaimPathElement::String("given_name".to_string())
                                ]),
                                values: None,
                                intent_to_retain: None,
                            },
                            ClaimQuery {
                                id: Some("family_name".to_string()),
                                path: test_claim_path(vec![
                                    ClaimPathElement::String("org.iso.18013.5.1".to_string()),
                                    ClaimPathElement::String("family_name".to_string())
                                ]),
                                values: None,
                                intent_to_retain: None,
                            },
                            ClaimQuery {
                                id: Some("portrait".to_string()),
                                path: test_claim_path(vec![
                                    ClaimPathElement::String("org.iso.18013.5.1".to_string()),
                                    ClaimPathElement::String("portrait".to_string())
                                ]),
                                values: None,
                                intent_to_retain: None,
                            }
                        ]),
                        claim_sets: None
                    },
                    CredentialQuery {
                        id: test_credential_query_id("mdl-address"),
                        format: Format::MsoMdoc,
                        multiple: None,
                        meta: MetaTypes::MsoMdocMeta {
                            doctype_value: "org.iso.18013.5.1.mDL".to_string(),
                        },
                        trusted_authorities: None,
                        require_cryptographic_holder_binding: Some(true),
                        claims: Some(vec![
                            ClaimQuery {
                                id: Some("resident_address".to_string()),
                                path: test_claim_path(vec![
                                    ClaimPathElement::String("org.iso.18013.5.1".to_string()),
                                    ClaimPathElement::String("resident_address".to_string())
                                ]),
                                values: None,
                                intent_to_retain: None,
                            },
                            ClaimQuery {
                                id: Some("resident_country".to_string()),
                                path: test_claim_path(vec![
                                    ClaimPathElement::String("org.iso.18013.5.1".to_string()),
                                    ClaimPathElement::String("resident_country".to_string())
                                ]),
                                values: None,
                                intent_to_retain: None,
                            }
                        ]),
                        claim_sets: None
                    },
                    CredentialQuery {
                        id: test_credential_query_id("photo_card-id"),
                        format: Format::MsoMdoc,
                        multiple: None,
                        meta: MetaTypes::MsoMdocMeta {
                            doctype_value: "org.iso.23220.photoid.1".to_string(),
                        },
                        trusted_authorities: None,
                        require_cryptographic_holder_binding: Some(true),
                        claims: Some(vec![
                            ClaimQuery {
                                id: Some("given_name".to_string()),
                                path: test_claim_path(vec![
                                    ClaimPathElement::String("org.iso.18013.5.1".to_string()),
                                    ClaimPathElement::String("given_name".to_string())
                                ]),
                                values: None,
                                intent_to_retain: None,
                            },
                            ClaimQuery {
                                id: Some("family_name".to_string()),
                                path: test_claim_path(vec![
                                    ClaimPathElement::String("org.iso.18013.5.1".to_string()),
                                    ClaimPathElement::String("family_name".to_string())
                                ]),
                                values: None,
                                intent_to_retain: None,
                            },
                            ClaimQuery {
                                id: Some("portrait".to_string()),
                                path: test_claim_path(vec![
                                    ClaimPathElement::String("org.iso.18013.5.1".to_string()),
                                    ClaimPathElement::String("portrait".to_string())
                                ]),
                                values: None,
                                intent_to_retain: None,
                            }
                        ]),
                        claim_sets: None
                    },
                    CredentialQuery {
                        id: test_credential_query_id("photo_card-address"),
                        format: Format::MsoMdoc,
                        multiple: None,
                        meta: MetaTypes::MsoMdocMeta {
                            doctype_value: "org.iso.23220.photoid.1".to_string(),
                        },
                        trusted_authorities: None,
                        require_cryptographic_holder_binding: Some(true),
                        claims: Some(vec![
                            ClaimQuery {
                                id: Some("resident_address".to_string()),
                                path: test_claim_path(vec![
                                    ClaimPathElement::String("org.iso.18013.5.1".to_string()),
                                    ClaimPathElement::String("resident_address".to_string())
                                ]),
                                values: None,
                                intent_to_retain: None,
                            },
                            ClaimQuery {
                                id: Some("resident_country".to_string()),
                                path: test_claim_path(vec![
                                    ClaimPathElement::String("org.iso.18013.5.1".to_string()),
                                    ClaimPathElement::String("resident_country".to_string())
                                ]),
                                values: None,
                                intent_to_retain: None,
                            }
                        ]),
                        claim_sets: None
                    }
                ],
                credential_sets: Some(vec![
                    CredentialSetQuery {
                        options: vec![
                            vec![CredentialQueryId::try_new("mdl-id").unwrap()],
                            vec![CredentialQueryId::try_new("photo_card-id").unwrap()]
                        ],
                        required: Some(true),
                    },
                    CredentialSetQuery {
                        options: vec![
                            vec![CredentialQueryId::try_new("mdl-address").unwrap()],
                            vec![CredentialQueryId::try_new("photo_card-address").unwrap()]
                        ],
                        required: Some(false),
                    }
                ])
            },
            from_str::<DcqlQuery>(include_str!("../../tests/examples/query_lang/complex_mdoc.json")).unwrap()
        );
    }

    #[test]
    fn test_oid4vp_example_credentials_alternatives_json() {
        assert_eq!(
            DcqlQuery {
                credentials: vec![
                    CredentialQuery {
                        id: test_credential_query_id("pid"),
                        format: Format::DcSdJwt,
                        multiple: None,
                        meta: MetaTypes::SdJwtMeta {
                            vct_values: vec!["https://credentials.example.com/identity_credential".to_string()],
                        },
                        trusted_authorities: None,
                        require_cryptographic_holder_binding: Some(true),
                        claims: Some(vec![
                            ClaimQuery {
                                id: None,
                                path: test_claim_path(vec![ClaimPathElement::String("given_name".to_string())]),
                                values: None,
                                intent_to_retain: None,
                            },
                            ClaimQuery {
                                id: None,
                                path: test_claim_path(vec![ClaimPathElement::String("family_name".to_string())]),
                                values: None,
                                intent_to_retain: None,
                            },
                            ClaimQuery {
                                id: None,
                                path: test_claim_path(vec![
                                    ClaimPathElement::String("address".to_string()),
                                    ClaimPathElement::String("street_address".to_string())
                                ]),
                                values: None,
                                intent_to_retain: None,
                            }
                        ]),
                        claim_sets: None
                    },
                    CredentialQuery {
                        id: test_credential_query_id("other_pid"),
                        format: Format::DcSdJwt,
                        multiple: None,
                        meta: MetaTypes::SdJwtMeta {
                            vct_values: vec!["https://othercredentials.example/pid".to_string()],
                        },
                        trusted_authorities: None,
                        require_cryptographic_holder_binding: Some(true),
                        claims: Some(vec![
                            ClaimQuery {
                                id: None,
                                path: test_claim_path(vec![ClaimPathElement::String("given_name".to_string())]),
                                values: None,
                                intent_to_retain: None,
                            },
                            ClaimQuery {
                                id: None,
                                path: test_claim_path(vec![ClaimPathElement::String("family_name".to_string())]),
                                values: None,
                                intent_to_retain: None,
                            },
                            ClaimQuery {
                                id: None,
                                path: test_claim_path(vec![
                                    ClaimPathElement::String("address".to_string()),
                                    ClaimPathElement::String("street_address".to_string())
                                ]),
                                values: None,
                                intent_to_retain: None,
                            }
                        ]),
                        claim_sets: None
                    },
                    CredentialQuery {
                        id: test_credential_query_id("pid_reduced_cred_1"),
                        format: Format::DcSdJwt,
                        multiple: None,
                        meta: MetaTypes::SdJwtMeta {
                            vct_values: vec!["https://credentials.example.com/reduced_identity_credential".to_string()],
                        },
                        trusted_authorities: None,
                        require_cryptographic_holder_binding: Some(true),
                        claims: Some(vec![
                            ClaimQuery {
                                id: None,
                                path: test_claim_path(vec![ClaimPathElement::String("family_name".to_string())]),
                                values: None,
                                intent_to_retain: None,
                            },
                            ClaimQuery {
                                id: None,
                                path: test_claim_path(vec![ClaimPathElement::String("given_name".to_string())]),
                                values: None,
                                intent_to_retain: None,
                            }
                        ]),
                        claim_sets: None
                    },
                    CredentialQuery {
                        id: test_credential_query_id("pid_reduced_cred_2"),
                        format: Format::DcSdJwt,
                        multiple: None,
                        meta: MetaTypes::SdJwtMeta {
                            vct_values: vec!["https://cred.example/residence_credential".to_string()],
                        },
                        trusted_authorities: None,
                        require_cryptographic_holder_binding: Some(true),
                        claims: Some(vec![
                            ClaimQuery {
                                id: None,
                                path: test_claim_path(vec![ClaimPathElement::String("postal_code".to_string())]),
                                values: None,
                                intent_to_retain: None,
                            },
                            ClaimQuery {
                                id: None,
                                path: test_claim_path(vec![ClaimPathElement::String("locality".to_string())]),
                                values: None,
                                intent_to_retain: None,
                            },
                            ClaimQuery {
                                id: None,
                                path: test_claim_path(vec![ClaimPathElement::String("region".to_string())]),
                                values: None,
                                intent_to_retain: None,
                            }
                        ]),
                        claim_sets: None
                    },
                    CredentialQuery {
                        id: test_credential_query_id("nice_to_have"),
                        format: Format::DcSdJwt,
                        multiple: None,
                        meta: MetaTypes::SdJwtMeta {
                            vct_values: vec!["https://company.example/company_rewards".to_string()],
                        },
                        trusted_authorities: None,
                        require_cryptographic_holder_binding: Some(true),
                        claims: Some(vec![ClaimQuery {
                            id: None,
                            path: test_claim_path(vec![ClaimPathElement::String("rewards_number".to_string())]),
                            values: None,
                            intent_to_retain: None,
                        }]),
                        claim_sets: None
                    },
                ],

                credential_sets: Some(vec![
                    CredentialSetQuery {
                        options: vec![
                            vec![CredentialQueryId::try_new("pid").unwrap()],
                            vec![CredentialQueryId::try_new("other_pid").unwrap()],
                            vec![
                                CredentialQueryId::try_new("pid_reduced_cred_1").unwrap(),
                                CredentialQueryId::try_new("pid_reduced_cred_2").unwrap()
                            ]
                        ],
                        required: Some(true)
                    },
                    CredentialSetQuery {
                        options: vec![vec![CredentialQueryId::try_new("nice_to_have").unwrap()]],
                        required: Some(false),
                    }
                ])
            },
            from_str::<DcqlQuery>(include_str!(
                "../../tests/examples/query_lang/credentials_alternatives.json"
            ))
            .unwrap()
        );
    }
    #[test]
    fn test_invalid_w3c_meta() {
        let invalid_json = r#"{
            "credentials": [
                {
                    "id": "my_credential",
                    "format": "ldp_vc",
                    "meta": {
                        "wrong_values": [
                            ["https://example.com/credential"]
                        ]
                    },
                    claims: []
                }
            ]
     }"#;
        let result = from_str::<DcqlQuery>(invalid_json);
        assert!(result.is_err());
    }

    #[test]
    fn test_claim_without_id_when_claim_sets_present() {
        // A claim that has no ID, but claim_sets is present
        let invalid_json = r#"{
            "id": "credential_id",
            "format": "ldp_vc",
            "meta": {
                "type_values": [
                    ["https://example.com/credential"]
                ]
            },
            "claims": [
                {
                    "path": ["some_path"]
                           }
            ],
            "claim_sets": [
                ["some_claim_id"]
            ]
        }"#;
        let result = serde_json::from_str::<CredentialQuery>(invalid_json);
        assert!(result.is_ok());

        // But validation should fail
        let credential_query = result.unwrap();
        let validation_result = credential_query.validate_all();
        assert!(validation_result.is_err());
    }

    #[test]
    fn test_claims_sets_references_unknown_id() {
        // A claim set that references an unknown claim ID
        let invalid_json = r#"
            {
                "id": "pid",
                "format": "dc+sd-jwt",
                "meta": {
                    "vct_values": ["https://credentials.example.com/identity_credential"]
                },
                "claims": [
                    {
                        "id": "a",
                        "path": ["last_name"]
                    },
                    {
                    "id": "b",
                        "path": ["postal_code"]
                    },
                    {
                        "id": "c",
                        "path": ["locality"]
                    },
                    {
                        "id": "d",
                        "path": ["region"]
                    },
                    {
                        "id": "e",
                        "path": ["date_of_birth"]
                    }
                ],
                "claim_sets": [
                    ["a", "c", "d", "e"],
                    ["a", "b", "e", "unknown_id"]
                ]
            }
            "#;
        let result = serde_json::from_str::<CredentialQuery>(invalid_json);
        assert!(result.is_ok(), "Deserialization failed: {}", result.unwrap_err());

        let credential_query = result.unwrap();
        let validation_result = credential_query.validate_all();
        assert!(validation_result.is_err());

        let error_string = validation_result.unwrap_err().to_string();
        assert!(
            error_string.contains("Claim ID 'unknown_id' not found in claims at claim_set[1][3]"),
            "Unexpected error message: {}",
            error_string
        );
    }

    #[test]
    fn test_omitted_meta_is_not_ok() {
        let valid_json = r#"{
            "id": "my_credential",
            "format": "ldp_vc",
            "claims": []
        }"#;
        let result = from_str::<CredentialQuery>(valid_json);
        assert!(result.is_err());
    }

    #[test]
    fn test_require_cryptographic_holder_binding() {
        let json = serde_json::json!({
            "id": "my_credential",
            "format": "dc+sd-jwt",
            "meta": {
                "vct_values": ["https://www.w3.org/2018/credentials/examples/v1#PersonalInformation"]
            },
            "claims": [
                {"path": ["credentialSubject", "familyName"]},
            ]
        });

        let credential_query: CredentialQuery =
            serde_json::from_value(json).expect("Failed to deserialize CredentialQuery");

        assert_eq!(credential_query.require_cryptographic_holder_binding, Some(true))
    }

    #[test]
    fn test_incorrect_metadata_format() {
        // The meta format does not correspond to the credential format
        let invalid_json = r#"{
                "id": "my_credential",
                "format": "dc+sd-jwt",
                "meta": {
                    "type_values": [
                        ["https://example.com/credential"]
                    ]
                },
                "claims": []
            }"#;

        let result = serde_json::from_str::<CredentialQuery>(invalid_json);
        assert!(result.is_ok());

        let credential = result.unwrap();
        let validation_result = credential.validate_all();
        assert!(validation_result.is_err());
    }

    #[test]
    fn test_invalid_meta_value() {
        // The credential format is correct, but the meta value format is not
        let invalid_json = r#"{
                "id": "my_credential",
                "format": "mso_mdoc",
                "meta": {
                    "doctype_value": [
                        ["https://example.com/credential"]
                    ]
                },
                "claims": []
            }"#;

        let result = serde_json::from_str::<CredentialQuery>(invalid_json);
        assert!(result.is_err());
    }

    #[test]
    fn test_credential_query_serialization_round_trip() {
        let original_credential = CredentialQuery {
            id: test_credential_query_id("basho"),
            format: Format::LdpVc,
            multiple: None,
            meta: MetaTypes::W3CFormatMeta {
                type_values: vec![vec!["https://example.com/credential".to_string()]],
            },
            trusted_authorities: None,
            require_cryptographic_holder_binding: Some(true),
            claims: Some(vec![ClaimQuery {
                id: None,
                path: test_claim_path(vec![ClaimPathElement::String("line_number".to_string())]),
                values: None,
                intent_to_retain: None,
            }]),
            claim_sets: None,
        };
        let json = serde_json::to_string(&original_credential).expect("Failed to serialize");
        let deserialized: CredentialQuery = serde_json::from_str(&json).expect("Failed to deserialize");
        assert_eq!(original_credential, deserialized);
    }

    #[test]
    fn test_credential_query_serialization() {
        let credential_query = CredentialQuery {
            id: test_credential_query_id("robbie"),
            format: Format::DcSdJwt,
            multiple: None,
            meta: MetaTypes::SdJwtMeta {
                vct_values: vec!["https://credentials.example.com/identity_credential".to_string()],
            },
            trusted_authorities: None,
            require_cryptographic_holder_binding: Some(true),
            claims: Some(vec![
                ClaimQuery {
                    id: Some("basho".to_string()),
                    path: test_claim_path(vec![ClaimPathElement::String("last_name".to_string())]),
                    values: None,
                    intent_to_retain: None,
                },
                ClaimQuery {
                    id: Some("casho".to_string()),
                    path: test_claim_path(vec![ClaimPathElement::String("first_name".to_string())]),
                    values: Some(test_claim_values(vec![ClaimValue::String("Matsuo".to_string())])),
                    intent_to_retain: None,
                },
            ]),
            claim_sets: Some(vec![vec!["basho".to_string(), "casho".to_string()]]),
        };
        let json = serde_json::to_string_pretty(&credential_query).expect("Failed to serialize");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("Failed to parse serialized JSON");
        assert_eq!(parsed["id"], "robbie");
        assert_eq!(parsed["format"], "dc+sd-jwt");
        assert_eq!(
            parsed["meta"]["vct_values"][0],
            "https://credentials.example.com/identity_credential"
        );

        assert_eq!(parsed["claims"][0]["id"], "basho");
        assert_eq!(parsed["claims"][0]["path"][0], "last_name");
        assert_eq!(parsed["claims"][1]["id"], "casho");
        assert_eq!(parsed["claims"][1]["path"][0], "first_name");
        assert_eq!(parsed["claims"][1]["values"][0], "Matsuo");
        assert_eq!(parsed["claim_sets"][0][0], "basho");
        assert_eq!(parsed["claim_sets"][0][1], "casho");

        assert!(!parsed.as_object().unwrap().contains_key("multiple"));
        assert!(!parsed.as_object().unwrap().contains_key("trusted_authorities"));
        assert!(
            parsed
                .as_object()
                .unwrap()
                .contains_key("require_cryptographic_holder_binding")
        );
    }

    pub static INVALID_CREDENTIAL_SET: LazyLock<serde_json::Value> = LazyLock::new(|| {
        serde_json::json!(
                       {
          "credentials": [
            {
              "id": "mdl-id",
              "format": "mso_mdoc",
              "meta": {
                "doctype_value": "org.iso.18013.5.1.mDL"
              },
              "claims": [
                {
                  "id": "given_name",
                  "path": ["org.iso.18013.5.1", "given_name"]
                },
                {
                  "id": "family_name",
                  "path": ["org.iso.18013.5.1", "family_name"]
                },
                {
                  "id": "portrait",
                  "path": ["org.iso.18013.5.1", "portrait"]
                }
              ]
            },
            {
              "id": "mdl-address",
              "format": "mso_mdoc",
              "meta": {
                "doctype_value": "org.iso.18013.5.1.mDL"
              },
              "claims": [
                {
                  "id": "resident_address",
                  "path": ["org.iso.18013.5.1", "resident_address"]
                },
                {
                  "id": "resident_country",
                  "path": ["org.iso.18013.5.1", "resident_country"]
                }
              ]
            },
            {
              "id": "photo_card-id",
              "format": "mso_mdoc",
              "meta": {
                "doctype_value": "org.iso.23220.photoid.1"
              },
              "claims": [
                {
                  "id": "given_name",
                  "path": ["org.iso.18013.5.1", "given_name"]
                },
                {
                  "id": "family_name",
                  "path": ["org.iso.18013.5.1", "family_name"]
                },
                {
                  "id": "portrait",
                  "path": ["org.iso.18013.5.1", "portrait"]
                }
              ]
            },
            {
              "id": "photo_card-address",
              "format": "mso_mdoc",
              "meta": {
                "doctype_value": "org.iso.23220.photoid.1"
              },
              "claims": [
                {
                  "id": "resident_address",
                  "path": ["org.iso.18013.5.1", "resident_address"]
                },
                {
                  "id": "resident_country",
                  "path": ["org.iso.18013.5.1", "resident_country"]
                }
              ]
            }
          ],
          "credential_sets": [
            {
              "options": [
                [ "fashion-police" ],
                [ "photo_card-id" ]
              ]
            },
            {
              "required": false,
              "options": [
                [ "mdl-address" ],
                [ "photo_card-address" ]
              ]
            }
          ]
        })
    });
    pub static CREDENTIAL_SET_OPTION_MISSING: LazyLock<serde_json::Value> = LazyLock::new(|| {
        serde_json::json!(
                       {
          "credentials": [
            {
              "id": "mdl-id",
              "format": "mso_mdoc",
              "meta": {
                "doctype_value": "org.iso.18013.5.1.mDL"
              },
              "claims": [
                {
                  "id": "given_name",
                  "path": ["org.iso.18013.5.1", "given_name"]
                },
                {
                  "id": "family_name",
                  "path": ["org.iso.18013.5.1", "family_name"]
                },
                {
                  "id": "portrait",
                  "path": ["org.iso.18013.5.1", "portrait"]
                }
              ]
            },
            {
              "id": "mdl-address",
              "format": "mso_mdoc",
              "meta": {
                "doctype_value": "org.iso.18013.5.1.mDL"
              },
              "claims": [
                {
                  "id": "resident_address",
                  "path": ["org.iso.18013.5.1", "resident_address"]
                },
                {
                  "id": "resident_country",
                  "path": ["org.iso.18013.5.1", "resident_country"]
                }
              ]
            },
            {
              "id": "photo_card-id",
              "format": "mso_mdoc",
              "meta": {
                "doctype_value": "org.iso.23220.photoid.1"
              },
              "claims": [
                {
                  "id": "given_name",
                  "path": ["org.iso.18013.5.1", "given_name"]
                },
                {
                  "id": "family_name",
                  "path": ["org.iso.18013.5.1", "family_name"]
                },
                {
                  "id": "portrait",
                  "path": ["org.iso.18013.5.1", "portrait"]
                }
              ]
            },
            {
              "id": "photo_card-address",
              "format": "mso_mdoc",
              "meta": {
                "doctype_value": "org.iso.23220.photoid.1"
              },
              "claims": [
                {
                  "id": "resident_address",
                  "path": ["org.iso.18013.5.1", "resident_address"]
                },
                {
                  "id": "resident_country",
                  "path": ["org.iso.18013.5.1", "resident_country"]
                }
              ]
            }
          ],
          "credential_sets": [
            {
              "options": [
                [ "fashion-police" ],
                [ ]
              ]
            },
            {
              "required": false,
              "options": [
                [ "mdl-address" ],
                [ "photo_card-address" ]
              ]
            }
          ]
        })
    });

    #[test]
    fn test_invalid_credential_set_id() {
        let result = serde_json::from_value::<DcqlQuery>(INVALID_CREDENTIAL_SET.clone());
        assert!(result.is_ok());

        let dcql_query = result.unwrap();
        let validation_result = dcql_query.validate_all();

        if let Err(ref err) = validation_result {
            println!("Validation error: {}", err);
        }
        assert!(validation_result.is_err());
    }

    #[test]
    fn test_invalid_credential_set_options() {
        let result = serde_json::from_value::<DcqlQuery>(CREDENTIAL_SET_OPTION_MISSING.clone());
        assert!(result.is_ok());

        let dcql_query = result.unwrap();
        let validation_result = dcql_query.validate_all();

        if let Err(ref err) = validation_result {
            println!("Validation error: {}", err);
        }
        assert!(validation_result.is_err());
    }

    #[test]
    fn test_oid4vp_examples_trusted_authorities() {
        // OID4VP 1.0, §6.1.1 Trusted Authorities Query: the examples of the three types it defines.
        for (json, type_, value) in [
            (
                include_str!("../../tests/examples/trusted_authorities/aki.json"),
                TrustedAuthorityType::Aki,
                "s9tIpPmhxdiuNkHMEWNpYim8S8Y",
            ),
            (
                include_str!("../../tests/examples/trusted_authorities/etsi_tl.json"),
                TrustedAuthorityType::EtsiTl,
                "https://lotl.example.com",
            ),
            (
                include_str!("../../tests/examples/trusted_authorities/openid_federation.json"),
                TrustedAuthorityType::OpenidFederation,
                "https://trustanchor.example.com",
            ),
        ] {
            let trusted_authority: TrustedAuthority = from_str(json).unwrap();
            assert_eq!(trusted_authority.type_, type_);
            assert_eq!(trusted_authority.values.as_ref(), &[value.to_owned()]);

            // Round trip: the type must not lose or invent fields.
            let expected: serde_json::Value = from_str(json).unwrap();
            assert_eq!(serde_json::to_value(&trusted_authority).unwrap(), expected);
        }
    }

    #[test]
    fn trusted_authority_of_another_type_is_kept() {
        let json = serde_json::json!({ "type": "x509_san_dns", "values": ["issuer.example.com"] });
        let trusted_authority: TrustedAuthority = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(
            trusted_authority.type_,
            TrustedAuthorityType::Other("x509_san_dns".to_owned())
        );
        assert_eq!(serde_json::to_value(&trusted_authority).unwrap(), json);
    }

    #[test]
    fn trusted_authority_without_values_is_rejected() {
        // OID4VP 1.0, §6.1.1: `values` is a non-empty array.
        let json = serde_json::json!({ "type": "aki", "values": [] });
        assert!(serde_json::from_value::<TrustedAuthority>(json).is_err());
    }
}
