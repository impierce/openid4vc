use crate::{IdToken, siopv2::SIOPv2};
use anyhow::{Result, ensure};
use oid4vc_core::{
    SubjectSyntaxType, Validator,
    authentication::subject::SigningSubject,
    authorization_request::{AuthorizationRequest, Object},
    authorization_response::AuthorizationResponse,
    jwt::{self, JwsAlgorithm, JwsHeader},
    openid4vc_extension::Extension,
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

    /// Validates the [`AuthorizationResponse`] to `authorization_request`, the request this relying party sent, and
    /// returns its ID Token. The ID Token has to be signed with the key its `kid` names and to answer the request: see
    /// [`IdToken::validate`]. The `state` of the response has to be the one of the request, if that has one.
    ///
    /// That an ID Token is used only once is the caller's to see to: accept one response per request.
    ///
    /// `accepted_algorithms` are the algorithms the relying party takes an ID Token in: the signing algorithms it
    /// supports, as `RelyingPartyManager` of `oid4vc-manager` passes them. A token signed with another is refused. The
    /// `id_token_signed_response_alg` of the request is not looked at: a relying party that takes only the algorithm
    /// it asked for passes that one.
    ///
    /// For an `OID4VP` response, use the `VpTokenValidator` of `oid4vp`.
    #[tracing::instrument(level = "debug", err, skip_all)]
    pub async fn validate_response(
        &self,
        authorization_request: &AuthorizationRequest<Object<SIOPv2>>,
        authorization_response: &AuthorizationResponse<SIOPv2>,
        accepted_algorithms: &[JwsAlgorithm],
    ) -> Result<IdToken> {
        tracing::debug!("Validating authorization response for Relying Party");
        let id_token = SIOPv2::decode_authorization_response(
            Validator::Subject(self.subject.clone()),
            authorization_response,
            accepted_algorithms,
        )
        .await?;

        let state = &authorization_request.body.state;
        ensure!(
            state.is_none() || *state == authorization_response.state,
            "The `state` of the response is not the one of the request."
        );

        let (kid, _) = jwt::extract_header(&authorization_response.extension.id_token)?;
        id_token.validate(authorization_request, &kid)?;

        Ok(id_token)
    }
}
