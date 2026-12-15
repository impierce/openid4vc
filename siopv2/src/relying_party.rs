use crate::siopv2::SIOPv2;
use anyhow::Result;
use oid4vc_core::{
    SubjectSyntaxType, Validator,
    authentication::subject::SigningSubject,
    authorization_request::{AuthorizationRequest, Object},
    authorization_response::AuthorizationResponse,
    jwt::{self, JwsAlgorithm, JwsHeader},
    openid4vc_extension::{Extension, ResponseHandle},
};
use std::collections::HashMap;

pub struct RelyingParty {
    // TODO: Strictly speaking a relying party doesn't need to have a [`Subject`]. It just needs methods to
    // sign and verify tokens. For simplicity we use a [`Subject`] here for now but we should consider a cleaner solution.
    pub subject: SigningSubject,
    pub default_subject_syntax_type: SubjectSyntaxType,
    pub sessions: HashMap<(String, String), AuthorizationRequest<Object<SIOPv2>>>,
}

impl RelyingParty {
    // TODO: Use RelyingPartyBuilder instead.
    pub fn new(subject: SigningSubject, default_subject_syntax_type: impl TryInto<SubjectSyntaxType>) -> Result<Self> {
        Ok(RelyingParty {
            subject,
            default_subject_syntax_type: default_subject_syntax_type
                .try_into()
                .map_err(|_| anyhow::anyhow!("Invalid did method."))?,
            sessions: HashMap::new(),
        })
    }

    #[tracing::instrument(level = "debug", err, skip(self, authorization_request, signing_algorithm))]
    pub async fn encode<E: Extension>(
        &self,
        authorization_request: &AuthorizationRequest<Object<E>>,
        signing_algorithm: impl TryInto<JwsAlgorithm>,
    ) -> Result<String> {
        let alg: JwsAlgorithm = signing_algorithm
            .try_into()
            .map_err(|_| anyhow::anyhow!("Invalid signing algorithm."))?;
        tracing::debug!(
            algorithm = %alg,
            default_syntax = %self.default_subject_syntax_type,
            "Encoding signed authorization request JWT for Relying Party"
        );
        let header = JwsHeader::new(alg).with_typ("oauth-authz-req+jwt");
        jwt::encode(
            self.subject.clone(),
            header,
            authorization_request,
            &self.default_subject_syntax_type.to_string(),
        )
        .await
    }

    #[deprecated(
        note = "This function is only used for validating `SIOPv2` Authorization Responses. For validating `OID4VP` Authorization Responses use the `VpTokenValidator` instead."
    )]
    /// Validates a [`AuthorizationResponse`] by decoding the header of the id_token, fetching the public key corresponding to
    /// the key identifier and finally decoding the id_token using the public key and by validating the signature.
    ///
    /// `accepted_algorithms` are the algorithms the relying party takes an ID Token in: the signing algorithms it
    /// supports, as `RelyingPartyManager` of `oid4vc-manager` passes them. A token signed with another is refused. The
    /// `id_token_signed_response_alg` of the request is not looked at: a relying party that takes only the algorithm
    /// it asked for passes that one.
    #[tracing::instrument(level = "debug", err, skip(self, authorization_response))]
    pub async fn validate_response<E: Extension>(
        &self,
        authorization_response: &AuthorizationResponse<E>,
        accepted_algorithms: &[JwsAlgorithm],
    ) -> Result<<E::ResponseHandle as ResponseHandle>::ResponseItem> {
        tracing::debug!("Validating authorization response for Relying Party");
        E::decode_authorization_response(
            Validator::Subject(self.subject.clone()),
            authorization_response,
            accepted_algorithms,
        )
        .await
    }
}
