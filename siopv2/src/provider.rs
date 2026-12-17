use crate::x509::{X509Client, X509Trust};
use anyhow::{Context as _, Result};
use jsonwebtoken::{Algorithm, jwk::JwkSet};
use oid4vc_core::utils::form_urlencoded::to_form_urlencoded_string;
use oid4vc_core::{
    SubjectSyntaxType, Validator,
    authentication::subject::SigningSubject,
    authorization_request::{AuthorizationRequest, Body, ByReference, ByValue, Object},
    authorization_response::AuthorizationResponse,
    openid4vc_extension::{Extension, ResponseHandle},
};
use reqwest::StatusCode;
use reqwest_middleware::{ClientBuilder, ClientWithMiddleware};
use reqwest_retry::{RetryTransientMiddleware, policies::ExponentialBackoff};
use std::str::FromStr;

/// A Self-Issued OpenID Provider (SIOP), which is responsible for generating and signing [`crate::IdToken`]'s in response to
/// [`AuthorizationRequest`]'s from [crate::relying_party::RelyingParty]'s (RPs). The [`Provider`] acts as a trusted intermediary between the RPs and
/// the user who is trying to authenticate.
#[derive(Debug)]
pub struct Provider {
    pub subject: SigningSubject,
    pub supported_subject_syntax_types: Vec<SubjectSyntaxType>,
    pub supported_signing_algorithms: Vec<Algorithm>,
    /// The client requests are sent with, with retries; also handed to the [`Extension`] to fetch
    /// `client_metadata_uri`.
    client: ClientWithMiddleware,
}

impl Provider {
    // TODO: Use ProviderBuilder instead.
    pub fn new(
        subject: SigningSubject,
        supported_subject_syntax_types: Vec<impl TryInto<SubjectSyntaxType>>,
        supported_signing_algorithms: Vec<Algorithm>,
    ) -> Result<Self> {
        Ok(Provider {
            subject,
            client: with_retries(ClientBuilder::new(oid4vc_core::http_client()).with(oid4vc_core::PublicHosts)),
            supported_subject_syntax_types: supported_subject_syntax_types
                .into_iter()
                .map(|subject_syntax_type| {
                    subject_syntax_type
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("Invalid did method."))
                })
                .collect::<Result<_>>()?,
            supported_signing_algorithms,
        })
    }

    /// Sends this provider's requests with `client` instead of [`oid4vc_core::http_client`], wrapped in the same retry
    /// middleware: fetching `request_uri` and `client_metadata_uri`, and sending the response. For an application with
    /// a TLS policy of its own, such as pinned roots or a test CA in a debug build. The checks of the default client
    /// ([`oid4vc_core::http`]) are then the application's.
    pub fn with_http_client(mut self, client: reqwest::Client) -> Self {
        self.client = with_retries(ClientBuilder::new(client));
        self
    }

    /// TODO: Add more validation rules.
    /// Takes a String and parses the [`AuthorizationRequest<Object>`] from the `request` parameter of the
    /// [`AuthorizationRequest<ByValue>`] or from the `request_uri` parameter of the [`AuthorizationRequest<ByReference>`].
    /// Only a request without either parameter is parsed from its parameters in the open; a request with a malformed
    /// one is refused. Parameters repeated outside a Request Object are ignored: "The authorization server MUST only
    /// use the parameters in the Request Object, even if the same parameter is provided in the query parameter"
    /// ([RFC 9101, Section 6.3](https://www.rfc-editor.org/rfc/rfc9101.html#section-6.3)).
    ///
    /// A Request Object is verified with the key its `kid` names. When the Client Identifier is a DID, that key has to
    /// be one of that DID. A request with its parameters in the open is not signed at all, and a Client Identifier
    /// that is not a DID is not authenticated here: whether to accept either is the caller's decision.
    ///
    /// A Request Object is refused when its `exp` is past or its `nbf` is to come (both optional), as in
    /// [`Self::validate_request_with_keys`]. A Request Object without `exp` never expires: a replay of it is the
    /// caller's to refuse, by its `nonce` or `state`.
    ///
    /// A Client Identifier with the `openid_federation:` prefix is refused: its Request Object has to be signed with
    /// the keys of its Trust Chain, see [`Self::validate_request_with_keys`]. So is one with the `x509_san_dns:` or
    /// `x509_hash:` prefix, signed or not: its Request Object has to be signed with the key of its certificate, see
    /// [`Self::validate_request_with_x509`].
    #[tracing::instrument(level = "debug", err, skip(self, authorization_request))]
    pub async fn validate_request(&self, authorization_request: String) -> Result<AuthorizationRequest<Object>> {
        tracing::debug!("Validating SIOPv2 authorization request");
        if !has_request_object(&authorization_request)
            && let Ok(authorization_request) = authorization_request.parse::<AuthorizationRequest<Object>>()
        {
            ensure_not_federation(&authorization_request.body.client_id)?;
            ensure_not_x509(&authorization_request.body.client_id)?;
            tracing::info!(client_id = %authorization_request.body.client_id, "Successfully validated SIOPv2 authorization request");
            return Ok(authorization_request);
        }
        let validator = Validator::Subject(self.subject.clone());
        let check_client_id = |client_id: &str| {
            ensure_not_federation(client_id)?;
            ensure_not_x509(client_id)
        };
        self.validate_request_object(
            authorization_request,
            check_client_id,
            async |client_id, request_object| {
                ensure_signed_by_client(&request_object, &client_id)?;
                let authorization_request: AuthorizationRequest<Object> = validator.decode(request_object).await?;
                ensure_valid_at(
                    &authorization_request.body.rfc7519_claims,
                    chrono::Utc::now().timestamp(),
                )?;
                Ok(authorization_request)
            },
        )
        .await
    }

    /// Like [`Self::validate_request`], for a Client Identifier whose keys the caller looks up, such as an OpenID
    /// Federation Entity Identifier (`openid_federation:`, [OpenID4VP 1.0, Section
    /// 5.9.3](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-5.9.3)).
    ///
    /// `keys_of` gets the Client Identifier of the request, prefix included, and returns the keys its Request Object
    /// has to be signed with. The Client Identifier is not authenticated yet, and anyone can put any in a request:
    /// `keys_of` must take the keys from where the client published them for that identifier, such as the metadata of
    /// a Trust Chain to a Trust Anchor the caller trusts. The key is chosen as [`oid4vc_core::jwt::decode_with_jwks`]
    /// does; a `kid` is not resolved as a DID URL.
    ///
    /// A Client Identifier that such keys cannot authenticate is refused before `keys_of` is called: one with the
    /// `x509_san_dns:` or `x509_hash:` prefix (see [`Self::validate_request_with_x509`]), with the
    /// `verifier_attestation:` prefix, or with the `redirect_uri:` prefix. Keys taken from the request itself, such as
    /// the `jwks` of its `client_metadata`, authenticate nothing.
    ///
    /// The Request Object is refused when its `exp` is past or its `nbf` is to come (both optional; without `exp`, it
    /// never expires). Its `iss` is
    /// ignored: "if it is present, the Wallet MUST ignore it" (OpenID4VP 1.0, Section 5). A request without a Request
    /// Object is refused: it carries no signature to verify.
    ///
    /// `client_metadata` and `client_metadata_uri` are removed from the returned request: "The client_metadata
    /// parameter, if present in the Authorization Request, MUST be ignored when this Client Identifier Prefix is used".
    /// Before converting the request to an extension's, the caller puts the metadata it resolved for the client in
    /// `body.extension` (as `client_metadata`).
    #[tracing::instrument(level = "debug", err, skip(self, authorization_request, keys_of))]
    pub async fn validate_request_with_keys<F, Fut>(
        &self,
        authorization_request: String,
        keys_of: F,
    ) -> Result<AuthorizationRequest<Object>>
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = Result<JwkSet>>,
    {
        tracing::debug!("Validating SIOPv2 authorization request with keys of its client");
        anyhow::ensure!(
            has_request_object(&authorization_request),
            "The authorization request has no Request Object; its client cannot be authenticated with keys."
        );
        let mut authorization_request = self
            .validate_request_object(
                authorization_request,
                ensure_authenticated_by_keys,
                async |client_id, request_object| {
                    let jwks = keys_of(client_id.clone()).await?;
                    let claims: serde_json::Value = oid4vc_core::jwt::decode_with_jwks(&request_object, &jwks)?;
                    // The claims are left out of the error: they are the verifier's request.
                    let authorization_request: AuthorizationRequest<Object> = serde_json::from_value(claims)
                        .map_err(|_| anyhow::anyhow!("The Request Object is not an authorization request."))?;
                    ensure_valid_at(
                        &authorization_request.body.rfc7519_claims,
                        chrono::Utc::now().timestamp(),
                    )?;
                    Ok(authorization_request)
                },
            )
            .await?;
        if let Some(extension) = authorization_request.body.extension.as_object_mut() {
            extension.remove("client_metadata");
            extension.remove("client_metadata_uri");
        }
        Ok(authorization_request)
    }

    /// Like [`Self::validate_request`], for a Client Identifier with the `x509_san_dns:` or `x509_hash:` prefix
    /// ([OpenID4VP 1.0, Section 5.9.3](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-5.9.3)):
    /// the Request Object is verified with the key of the leaf certificate in its `x5c` header, once the chain
    /// validates against the trust anchors of `trust`, as [`crate::x509::verify_request_object`] describes. Returns
    /// the request together with its Verifier: the DNS name or hash the certificate authenticates, and the
    /// certificates.
    ///
    /// A request without a Request Object is refused, as is a Client Identifier with any other prefix: "The request
    /// MUST be signed with the private key corresponding to the public key in the leaf X.509 certificate". A `kid` in
    /// the Request Object is never resolved. Parameters repeated outside the Request Object are ignored, as in
    /// [`Self::validate_request`].
    #[tracing::instrument(level = "debug", err, skip(self, authorization_request, trust))]
    pub async fn validate_request_with_x509(
        &self,
        authorization_request: String,
        trust: &X509Trust,
    ) -> Result<(AuthorizationRequest<Object>, X509Client)> {
        tracing::debug!("Validating SIOPv2 authorization request of a client with an X.509 certificate");
        anyhow::ensure!(
            has_request_object(&authorization_request),
            "The authorization request has no Request Object; a client with an X.509 Client Identifier Prefix signs its \
             requests."
        );
        let mut client = None;
        let authorization_request = self
            .validate_request_object(
                authorization_request,
                crate::x509::ensure_client_identifier,
                async |client_id, request_object| {
                    let (authorization_request, verified) = crate::x509::verify_request_object(
                        &client_id,
                        &request_object,
                        trust,
                        chrono::Utc::now().timestamp(),
                    )?;
                    client = Some(verified);
                    Ok(authorization_request)
                },
            )
            .await?;
        let client = client.ok_or_else(|| anyhow::anyhow!("The Request Object has not been verified."))?;
        Ok((authorization_request, client))
    }

    /// Reads the Request Object of a request passed by value (`request`) or by reference (`request_uri`), checks its
    /// `typ`, decodes it with `decode` (given the Client Identifier of the request and the Request Object) and checks
    /// that the Request Object names the same Client Identifier. `check_client_id` gets the Client Identifier of the
    /// request first, so that a request this path refuses anyway makes the Wallet fetch no `request_uri`.
    async fn validate_request_object(
        &self,
        authorization_request: String,
        check_client_id: impl FnOnce(&str) -> Result<()>,
        decode: impl AsyncFnOnce(String, String) -> Result<AuthorizationRequest<Object>>,
    ) -> Result<AuthorizationRequest<Object>> {
        let (client_id, request_object) = if let Ok(authorization_request) =
            AuthorizationRequest::<ByValue>::from_str(&authorization_request)
        {
            let client_id = authorization_request.body.client_id().clone();
            check_client_id(&client_id)?;
            (client_id, authorization_request.body.request)
        } else if let Ok(authorization_request) = AuthorizationRequest::<ByReference>::from_str(&authorization_request)
        {
            let client_id = authorization_request.body.client_id().clone();
            check_client_id(&client_id)?;
            // The `request_uri` is left out of the error: it gives access to the request.
            let response =
                oid4vc_core::send_without_url(self.client.get(authorization_request.body.request_uri.clone()))
                    .await
                    .context("Could not fetch the Request Object")?;
            (client_id, oid4vc_core::read_text(response).await?)
        } else {
            return Err(anyhow::anyhow!("Invalid SIOPv2 authorization request format."));
        };
        ensure_request_object_typ(&request_object)?;
        let authorization_request = decode(client_id.clone(), request_object).await?;
        anyhow::ensure!(authorization_request.body.client_id == client_id, "Client id mismatch.");

        tracing::info!(client_id = %authorization_request.body.client_id, "Successfully validated SIOPv2 authorization request");
        Ok(authorization_request)
    }

    #[tracing::instrument(level = "debug", err, skip(self, authorization_request))]
    pub async fn get_matching_signing_algorithm<E: Extension>(
        &self,
        authorization_request: &AuthorizationRequest<Object<E>>,
    ) -> Result<Algorithm> {
        let relying_party_supported_algorithms =
            E::get_relying_party_supported_algorithms(&self.client, &authorization_request.body.extension).await?;

        self.supported_signing_algorithms
            .iter()
            .find(|supported_algorithm| relying_party_supported_algorithms.contains(supported_algorithm))
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("No matching signing algorithm found between Provider and Relying Party."))
    }

    #[tracing::instrument(level = "debug", err, skip(self, authorization_request))]
    pub async fn get_matching_subject_syntax_type<E: Extension>(
        &self,
        authorization_request: &AuthorizationRequest<Object<E>>,
    ) -> Result<SubjectSyntaxType> {
        let relying_party_supported_syntax_types =
            E::get_relying_party_supported_syntax_types(&self.client, &authorization_request.body.extension).await?;

        self.supported_subject_syntax_types
            .iter()
            .find(|supported_syntax_type| relying_party_supported_syntax_types.contains(supported_syntax_type))
            // If no match is found, use the first supported syntax type as a fallback.
            .or_else(|| self.supported_subject_syntax_types.first())
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("No matching subject syntax type found between Provider and Relying Party."))
    }

    /// Generates an [`AuthorizationResponse`] in response to an [`AuthorizationRequest`] and the user's claims. The [`AuthorizationResponse`]
    /// contains an [`crate::IdToken`], which is signed by the [`oid4vc_core::Subject`] of the [`Provider`].
    #[tracing::instrument(level = "debug", err, skip(self, authorization_request, input))]
    pub async fn generate_response<E: Extension>(
        &self,
        authorization_request: &AuthorizationRequest<Object<E>>,
        input: <E::ResponseHandle as ResponseHandle>::Input,
    ) -> Result<AuthorizationResponse<E>> {
        let redirect_uri = authorization_request.body.uri.uri().to_string();
        let state = authorization_request.body.state.clone();

        // Only the host is logged: the path or query of a `response_uri` can identify the transaction.
        let redirect_host = authorization_request.body.uri.uri().host_str().unwrap_or_default();
        tracing::info!(%redirect_host, "Generating SIOPv2 authorization response");

        let signing_algorithm = self.get_matching_signing_algorithm(authorization_request).await?;
        let subject_syntax_type = self.get_matching_subject_syntax_type(authorization_request).await?;
        tracing::debug!(?signing_algorithm, %subject_syntax_type, "Selected algorithm and subject syntax type for SIOPv2 response");

        let jwts = E::generate_token(
            self.subject.clone(),
            &authorization_request.body.client_id,
            &authorization_request.body.extension,
            &input,
            subject_syntax_type.clone(),
            signing_algorithm,
        )
        .await?;

        E::build_authorization_response(jwts, input, redirect_uri, state)
    }

    #[tracing::instrument(level = "debug", err, skip(self, authorization_response))]
    pub async fn send_response<E: Extension>(
        &self,
        authorization_response: &AuthorizationResponse<E>,
    ) -> Result<StatusCode> {
        let redirect_uri = url::Url::parse(&authorization_response.redirect_uri)
            .map_err(|_| anyhow::anyhow!("The `redirect_uri` or `response_uri` of the response is not a URL."))?;
        // Only the host is logged, and it is left out of a failure: the path or query of a `response_uri` can
        // identify the transaction.
        tracing::info!(
            redirect_host = redirect_uri.host_str().unwrap_or_default(),
            "Sending SIOPv2 authorization response"
        );
        let encoded = to_form_urlencoded_string(&authorization_response)
            .map_err(|err| anyhow::anyhow!("Failed to encode authorization response: {err}"))?;

        let response = oid4vc_core::send_without_url(
            self.client
                .post(redirect_uri)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(encoded),
        )
        .await
        .context("Could not send the authorization response")?;

        let status = response.status();
        tracing::debug!(?status, "Received response from relying party callback");
        Ok(status)
    }
}

/// The JOSE `typ` a Request Object must carry: "Wallets MUST NOT process Request Objects where the typ Header
/// Parameter is not present or does not have the value oauth-authz-req+jwt" (OpenID4VP 1.0, Section 5; RFC 9101,
/// Section 10.8). Compared as a media type (RFC 7515, Section 4.1.9): case-insensitively, `application/` optional.
fn ensure_request_object_typ(request_object: &str) -> Result<()> {
    ensure_typ(jsonwebtoken::decode_header(request_object)?.typ.as_deref())
}

/// Refuses a Request Object whose `typ` is `typ`, unless it is `oauth-authz-req+jwt`, as [`ensure_request_object_typ`].
pub(crate) fn ensure_typ(typ: Option<&str>) -> Result<()> {
    let lowercase = typ.map(str::to_ascii_lowercase);
    let media_type = lowercase
        .as_deref()
        .map(|typ| typ.strip_prefix("application/").unwrap_or(typ));
    anyhow::ensure!(
        media_type == Some("oauth-authz-req+jwt"),
        "The Request Object's typ is {typ:?}, not \"oauth-authz-req+jwt\"; it is not processed."
    );
    Ok(())
}

/// Refuses a Request Object under a DID Client Identifier that a key of another DID signed. The signature is verified
/// with the key the `kid` names, so without this check anyone could sign a request in the name of any DID. With a DID
/// as Client Identifier, "the request MUST be signed with a private key associated with the DID" and the `kid` "MUST
/// be a DID URL referring to a verification method in the DID Document" ([OpenID4VP 1.0, Section
/// 5.9.3](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-5.9.3)); the DID may come with
/// the `decentralized_identifier` prefix or, as in SIOPv2, without one.
///
/// A Client Identifier with a prefix authenticated by other means than a DID is refused, also when a DID follows the
/// prefix: `x509_san_dns` and `x509_hash` (a key of the `x5c` certificate), `verifier_attestation` (the key of the
/// attestation's `cnf`), `openid_federation` (a key of the Trust Chain), and `redirect_uri` (requests "cannot be
/// signed"). A Request Object verified with the key a `kid` names does not authenticate them, and a wallet taking the
/// DID after such a prefix as the client's would show the request as that DID's.
///
/// Any other Client Identifier that is not a DID passes: this library cannot authenticate it.
fn ensure_signed_by_client(request_object: &str, client_id: &str) -> Result<()> {
    const OTHERWISE_AUTHENTICATED: [&str; 5] = [
        "x509_san_dns:",
        "x509_hash:",
        "verifier_attestation:",
        "openid_federation:",
        "redirect_uri:",
    ];
    if let Some(prefix) = OTHERWISE_AUTHENTICATED
        .iter()
        .find(|prefix| client_id.starts_with(**prefix))
    {
        anyhow::bail!(
            "A Client Identifier with the `{}` prefix is not authenticated by the key the `kid` names; the Request \
             Object is not processed.",
            prefix.trim_end_matches(':')
        );
    }
    let client_did = client_id.strip_prefix("decentralized_identifier:").unwrap_or(client_id);
    if !client_did.starts_with("did:") {
        return Ok(());
    }
    let kid = jsonwebtoken::decode_header(request_object)?.kid.unwrap_or_default();
    // The DID of a DID URL ends where its path, query or fragment starts.
    let signer = kid.split(['/', '?', '#']).next().unwrap_or_default();
    anyhow::ensure!(
        signer == client_did,
        "The Request Object is not signed with a key of its Client Identifier; it is not processed."
    );
    Ok(())
}

/// Whether the request has a `request` or `request_uri` parameter, whatever its value: a malformed one, such as a
/// `request_uri` that is not a URL, is refused on the Request Object path instead of leaving the request to its
/// parameters in the open.
fn has_request_object(authorization_request: &str) -> bool {
    url::Url::parse(authorization_request).is_ok_and(|url| {
        url.query_pairs()
            .any(|(parameter, _)| parameter == "request" || parameter == "request_uri")
    })
}

/// Refuses an `openid_federation:` Client Identifier on a path that authenticates no client by its Trust Chain: anyone
/// could sign a request in the name of any Entity Identifier.
fn ensure_not_federation(client_id: &str) -> Result<()> {
    anyhow::ensure!(
        !client_id.starts_with("openid_federation:"),
        "A Client Identifier with the `openid_federation:` prefix is authenticated with the keys of its Trust Chain."
    );
    Ok(())
}

/// Refuses an `x509_san_dns:` or `x509_hash:` Client Identifier on a path that does not verify Request Objects under
/// `x5c`: anyone could send a request in the name of any DNS name or certificate.
fn ensure_not_x509(client_id: &str) -> Result<()> {
    anyhow::ensure!(
        !crate::x509::has_x509_prefix(client_id),
        "A Client Identifier with an X.509 prefix is not authenticated by the key the `kid` names, by keys looked up \
         for it, nor without a signature: its Request Object is verified with the key of its certificate, see \
         `Provider::validate_request_with_x509`."
    );
    Ok(())
}

/// Refuses a Client Identifier that keys looked up for it cannot authenticate (see
/// [`Provider::validate_request_with_keys`]): an X.509 prefix (the key of the certificate in the `x5c` header), the
/// `verifier_attestation:` prefix (the `cnf` key of the attestation in the `jwt` header, which the lookup does not
/// see) and the `redirect_uri:` prefix (requests "cannot be signed", OpenID4VP 1.0, Section 5.9.3).
fn ensure_authenticated_by_keys(client_id: &str) -> Result<()> {
    ensure_not_x509(client_id)?;
    for prefix in ["verifier_attestation:", "redirect_uri:"] {
        anyhow::ensure!(
            !client_id.starts_with(prefix),
            "A Client Identifier with the `{}` prefix is not authenticated by keys looked up for it; the Request \
             Object is not processed.",
            prefix.trim_end_matches(':')
        );
    }
    Ok(())
}

/// How far the `nbf` of a Request Object may lie ahead of the wallet's clock, which can run behind the Verifier's.
const NOT_BEFORE_LEEWAY_SECONDS: i64 = 60;

/// Refuses a Request Object whose `exp` is past at `now` (seconds since the Unix epoch), or whose `nbf` is to come
/// (RFC 7519, Sections 4.1.4 and 4.1.5). Both are optional: a Request Object without `exp` never expires, and OpenID4VP
/// 1.0 does not require one. Its `iss` is not looked at: "if it is present, the Wallet
/// MUST ignore it" (OpenID4VP 1.0, Section 5).
pub(crate) fn ensure_valid_at(claims: &oid4vc_core::RFC7519Claims, now: i64) -> Result<()> {
    if let Some(exp) = claims.exp {
        anyhow::ensure!(exp > now, "The Request Object has expired; it is not processed.");
    }
    if let Some(nbf) = claims.nbf {
        anyhow::ensure!(
            nbf <= now + NOT_BEFORE_LEEWAY_SECONDS,
            "The Request Object is not valid yet (`nbf`); it is not processed."
        );
    }
    Ok(())
}

/// `client` with the retries every request of the provider gets.
fn with_retries(client: ClientBuilder) -> ClientWithMiddleware {
    let retry_policy = ExponentialBackoff::builder().build_with_max_retries(5);
    client
        .with(RetryTransientMiddleware::new_with_policy(retry_policy))
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{siopv2::SIOPv2, test_utils::TestSubject};
    use std::sync::Arc;

    /// A compact JWS whose JOSE header has this `typ` (the `typ` check reads only the header).
    fn jws_with_typ(typ: Option<&str>) -> String {
        jws_with_header(typ, Some("k"))
    }

    /// A compact JWS whose JOSE header has this `typ` and `kid`.
    fn jws_with_header(typ: Option<&str>, kid: Option<&str>) -> String {
        let mut header = jsonwebtoken::Header::new(Algorithm::HS256);
        header.typ = typ.map(str::to_string);
        header.kid = kid.map(str::to_string);
        jsonwebtoken::encode(
            &header,
            &serde_json::json!({}),
            &jsonwebtoken::EncodingKey::from_secret(b"test").unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn request_object_typ_must_be_oauth_authz_req_jwt() {
        for typ in [
            "oauth-authz-req+jwt",
            "application/oauth-authz-req+jwt",
            "OAuth-Authz-Req+JWT",
        ] {
            assert!(ensure_request_object_typ(&jws_with_typ(Some(typ))).is_ok(), "{typ}");
        }
        for typ in [None, Some("JWT"), Some("jwt")] {
            let error = ensure_request_object_typ(&jws_with_typ(typ)).unwrap_err().to_string();
            assert!(error.contains("not processed"), "{typ:?}: {error}");
        }
    }

    #[test]
    fn request_object_under_a_did_must_be_signed_with_a_key_of_that_did() {
        let signed_by = |kid: Option<&str>| jws_with_header(Some("oauth-authz-req+jwt"), kid);

        for (client_id, kid) in [
            ("did:example:verifier", "did:example:verifier#key-1"),
            (
                "decentralized_identifier:did:example:verifier",
                "did:example:verifier#key-1",
            ),
            (
                "did:web:example.com:verifier",
                "did:web:example.com:verifier?versionId=1#key-1",
            ),
            ("did:example:verifier", "did:example:verifier/path#key-1"),
        ] {
            assert!(
                ensure_signed_by_client(&signed_by(Some(kid)), client_id).is_ok(),
                "{client_id} {kid}"
            );
        }

        for (client_id, kid) in [
            ("did:example:verifier", Some("did:example:attacker#key-1")),
            (
                "decentralized_identifier:did:example:verifier",
                Some("did:example:attacker#key-1"),
            ),
            // Another DID that starts like the Client Identifier.
            ("did:example:verifier", Some("did:example:verifier2#key-1")),
            ("did:example:verifier", Some("did:example:verifier:attacker#key-1")),
            ("did:example:verifier", Some("#key-1")),
            ("did:example:verifier", Some("key-1")),
            ("did:example:verifier", None),
        ] {
            let error = ensure_signed_by_client(&signed_by(kid), client_id)
                .unwrap_err()
                .to_string();
            assert!(error.contains("not processed"), "{client_id} {kid:?}: {error}");
        }

        // A prefix authenticated by other means than a DID, with or without a DID after it.
        for client_id in [
            "x509_san_dns:did:example:verifier",
            "x509_hash:did:example:verifier",
            "verifier_attestation:did:example:verifier",
            "openid_federation:did:example:verifier",
            "redirect_uri:did:example:verifier",
            "x509_san_dns:client.example.org",
            "openid_federation:https://client.example.org",
            "redirect_uri:https://client.example.org/cb",
        ] {
            let error = ensure_signed_by_client(&signed_by(Some("did:example:verifier#key-1")), client_id)
                .unwrap_err()
                .to_string();
            assert!(error.contains("not processed"), "{client_id}: {error}");
        }

        // Not a DID: nothing here to compare the `kid` with.
        for client_id in ["https://client.example.org", "origin:https://client.example.org"] {
            assert!(
                ensure_signed_by_client(&signed_by(Some("did:example:verifier#key-1")), client_id).is_ok(),
                "{client_id}"
            );
        }
    }

    #[tokio::test]
    async fn test_provider() {
        // Create a new subject and validator.
        let subject = TestSubject::new("did:test:123".to_string(), "key_id".to_string()).unwrap();

        // Create a new provider.
        let provider = Provider::new(Arc::new(subject), vec!["did:test"], vec![Algorithm::EdDSA]).unwrap();

        // Get a new SIOP authorization_request with response mode `direct_post` for cross-device communication.
        let request_url = "\
            siopv2://idtoken?\
                scope=openid\
                &response_type=id_token\
                &client_id=did%3Aexample%3AEiDrihTRe0GMdc3K16kgJB3Xbl9Hb8oqVHjzm6ufHcYDGA\
                &redirect_uri=https%3A%2F%2Fclient.example.org%2Fcb\
                &response_mode=direct_post\
                &client_metadata=%7B%22subject_syntax_types_supported%22%3A\
                %5B%22did%3Atest%22%5D%2C%0A%20%20%20%20\
                %22id_token_signing_alg_values_supported%22%3A%5B%22EdDSA%22%5D%7D\
                &nonce=n-0S6_WzA2Mj\
            ";

        // Let the provider validate the authorization_request.
        let authorization_request: AuthorizationRequest<Object> =
            provider.validate_request(request_url.to_string()).await.unwrap();

        let authorization_request =
            AuthorizationRequest::<Object<SIOPv2>>::from_generic(&authorization_request).unwrap();

        // Test whether the provider can generate a authorization_response for the authorization_request succesfully.
        assert!(
            provider
                .generate_response(&authorization_request, Default::default())
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn client_metadata_uri_is_fetched_with_the_client_given_with_with_http_client() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{header, method, path},
        };

        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/client_metadata"))
            .and(header("x-provider-client", "yes"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "subject_syntax_types_supported": ["did:test"],
                "id_token_signed_response_alg": "EdDSA"
            })))
            .expect(2)
            .mount(&mock_server)
            .await;

        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-provider-client", reqwest::header::HeaderValue::from_static("yes"));
        let subject = TestSubject::new("did:test:123".to_string(), "key_id".to_string()).unwrap();
        let provider = Provider::new(Arc::new(subject), vec!["did:test"], vec![Algorithm::EdDSA])
            .unwrap()
            .with_http_client(reqwest::Client::builder().default_headers(headers).build().unwrap());

        let client_metadata_uri = format!("{}/client_metadata", mock_server.uri());
        let request_url = format!(
            "siopv2://idtoken?scope=openid&response_type=id_token&client_id=did%3Aexample%3A123\
            &redirect_uri=https%3A%2F%2Fclient.example.org%2Fcb&response_mode=direct_post\
            &client_metadata_uri={}&nonce=n-0S6_WzA2Mj",
            url::form_urlencoded::byte_serialize(client_metadata_uri.as_bytes()).collect::<String>()
        );
        let authorization_request = provider.validate_request(request_url).await.unwrap();
        let authorization_request =
            AuthorizationRequest::<Object<SIOPv2>>::from_generic(&authorization_request).unwrap();

        // The mock verifies on drop that both requests carried the header of the given client.
        assert_eq!(
            provider
                .get_matching_signing_algorithm(&authorization_request)
                .await
                .unwrap(),
            Algorithm::EdDSA
        );
        assert_eq!(
            provider
                .get_matching_subject_syntax_type(&authorization_request)
                .await
                .unwrap(),
            "did:test".parse::<SubjectSyntaxType>().unwrap()
        );
    }

    #[tokio::test]
    async fn the_default_client_refuses_a_request_uri_on_a_non_public_address() {
        let subject = TestSubject::new("did:test:123".to_string(), "key_id".to_string()).unwrap();
        let provider = Provider::new(Arc::new(subject), vec!["did:test"], vec![Algorithm::EdDSA]).unwrap();

        let error = provider
            .validate_request(
                "openid://?client_id=did%3Aexample%3A123&request_uri=https%3A%2F%2F127.0.0.1%2Frequest".to_string(),
            )
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("is not a public address"), "{error:#}");
    }

    #[tokio::test]
    async fn test_validate_request_rejects_invalid_request_object() {
        let subject = TestSubject::new("did:test:123".to_string(), "key_id".to_string()).unwrap();
        let provider = Provider::new(Arc::new(subject), vec!["did:test"], vec![Algorithm::EdDSA]).unwrap();

        assert!(
            provider
                .validate_request("siopv2://idtoken?client_id=did%3Aexample%3A123&request=not-a-jwt".to_string())
                .await
                .is_err()
        );
    }

    const FEDERATION_CLIENT_ID: &str = "openid_federation:https://verifier.example";

    /// The DID of the test subject, whose key signs the Request Objects of [`signed_request_object`].
    const DID_CLIENT_ID: &str = "did:test:123";

    /// A Request Object the test subject signs, with this `typ` and these claims on top of a SIOPv2 request of
    /// `client_id`, and the JWK Set with the subject's key under its `kid`.
    async fn signed_request_object(client_id: &str, typ: &str, claims: serde_json::Value) -> (String, JwkSet) {
        let subject = Arc::new(TestSubject::new(DID_CLIENT_ID.to_string(), format!("{DID_CLIENT_ID}#key_id")).unwrap());
        let header = jsonwebtoken::Header {
            typ: Some(typ.to_string()),
            ..jsonwebtoken::Header::new(Algorithm::EdDSA)
        };
        let mut request = serde_json::json!({
            "scope": "openid",
            "response_type": "id_token",
            "client_id": client_id,
            "redirect_uri": "https://verifier.example/cb",
            "response_mode": "direct_post",
            "client_metadata": {
                "subject_syntax_types_supported": ["did:test"],
                "id_token_signing_alg_values_supported": ["EdDSA"]
            },
            "nonce": "n-0S6_WzA2Mj"
        });
        request
            .as_object_mut()
            .unwrap()
            .extend(claims.as_object().unwrap().clone());
        let request_object = oid4vc_core::jwt::encode(subject.clone(), header, request, "did:test")
            .await
            .unwrap();
        let kid = jsonwebtoken::decode_header(&request_object).unwrap().kid.unwrap();
        let mut jwk = oid4vc_core::jwt::public_jwk(
            &oid4vc_core::Verify::public_key(subject.as_ref(), &kid).await.unwrap(),
            Algorithm::EdDSA,
        )
        .unwrap();
        jwk.common.key_id = Some(kid);
        (request_object, JwkSet { keys: vec![jwk] })
    }

    async fn federation_request_object(client_id: &str) -> (String, JwkSet) {
        signed_request_object(client_id, "oauth-authz-req+jwt", serde_json::json!({})).await
    }

    fn encoded(value: &str) -> String {
        url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
    }

    fn by_value(client_id: &str, request_object: &str) -> String {
        format!(
            "openid://?client_id={}&request={}",
            encoded(client_id),
            encoded(request_object)
        )
    }

    #[tokio::test]
    async fn a_request_uri_that_cannot_be_fetched_is_left_out_of_the_error() {
        const SECRET: &str = "s3cr3t-request-handle";
        // A builder error (the default client speaks HTTPS only) and an address `PublicHosts` refuses, both after the
        // retry middleware.
        for (request_uri, cause) in [
            (
                format!("http://verifier.example/request/{SECRET}?token={SECRET}"),
                "URL scheme is not allowed",
            ),
            (
                format!("https://127.0.0.1/request/{SECRET}?token={SECRET}"),
                "`127.0.0.1` is not a public address",
            ),
        ] {
            let request = format!("openid://?client_id=did:test:123&request_uri={}", encoded(&request_uri));
            let error = format!("{:#}", provider().validate_request(request).await.unwrap_err());
            assert!(error.starts_with("Could not fetch the Request Object"), "{error}");
            assert!(error.contains(cause), "{error}");
            for part in [SECRET, "token=", "/request/", "for url"] {
                assert!(!error.contains(part), "{part:?} in {error}");
            }
        }
    }

    #[tokio::test]
    async fn a_response_that_cannot_be_sent_leaves_its_uri_out_of_the_error() {
        const SECRET: &str = "s3cr3t-transaction";
        for (redirect_uri, cause) in [
            (
                format!("http://verifier.example/post/{SECRET}?transaction={SECRET}"),
                "URL scheme is not allowed",
            ),
            (
                format!("https://127.0.0.1/post/{SECRET}?transaction={SECRET}"),
                "`127.0.0.1` is not a public address",
            ),
        ] {
            let response = AuthorizationResponse::<SIOPv2> {
                redirect_uri,
                state: None,
                extension: crate::siopv2::AuthorizationResponseParameters {
                    id_token: "eyJ9.e30.".to_string(),
                },
            };
            let error = format!("{:#}", provider().send_response(&response).await.unwrap_err());
            assert!(
                error.starts_with("Could not send the authorization response"),
                "{error}"
            );
            assert!(error.contains(cause), "{error}");
            for part in [SECRET, "transaction=", "/post/", "for url"] {
                assert!(!error.contains(part), "{part:?} in {error}");
            }
        }
    }

    fn provider() -> Provider {
        let subject = TestSubject::new("did:test:123".to_string(), "key_id".to_string()).unwrap();
        Provider::new(Arc::new(subject), vec!["did:test"], vec![Algorithm::EdDSA]).unwrap()
    }

    async fn with_keys(request: String, jwks: JwkSet) -> Result<AuthorizationRequest<Object>> {
        provider().validate_request_with_keys(request, async |_| Ok(jwks)).await
    }

    #[tokio::test]
    async fn a_request_object_is_verified_with_the_keys_of_its_client() {
        let (request_object, jwks) = federation_request_object(FEDERATION_CLIENT_ID).await;

        let authorization_request = provider()
            .validate_request_with_keys(by_value(FEDERATION_CLIENT_ID, &request_object), async |client_id| {
                assert_eq!(client_id, FEDERATION_CLIENT_ID);
                Ok(jwks)
            })
            .await
            .unwrap();

        assert_eq!(authorization_request.body.client_id, FEDERATION_CLIENT_ID);
        // "The client_metadata parameter, if present in the Authorization Request, MUST be ignored" (OpenID4VP 1.0,
        // Section 5.9.3): the caller puts the metadata of the Trust Chain in its place.
        assert_eq!(authorization_request.body.extension.get("client_metadata"), None);
        assert_eq!(authorization_request.body.extension["nonce"], "n-0S6_WzA2Mj");
    }

    #[tokio::test]
    async fn keys_looked_up_do_not_authenticate_clients_authenticated_otherwise() {
        // A caller taking the keys from the request itself (the `jwks` of its `client_metadata`) would otherwise
        // authenticate `x509_san_dns:anything` with any key.
        for (client_id, expected) in [
            ("x509_san_dns:verifier.example", "X.509 prefix"),
            ("x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk", "X.509 prefix"),
            ("verifier_attestation:verifier.example", "`verifier_attestation` prefix"),
            ("redirect_uri:https://verifier.example/cb", "`redirect_uri` prefix"),
        ] {
            let (request_object, jwks) = federation_request_object(client_id).await;
            let looked_up = std::sync::atomic::AtomicBool::new(false);
            let error = provider()
                .validate_request_with_keys(by_value(client_id, &request_object), async |_| {
                    looked_up.store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok(jwks)
                })
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{client_id}: {error}");
            assert!(!looked_up.into_inner(), "{client_id}: keys looked up");
        }
    }

    #[tokio::test]
    async fn a_request_uri_is_not_fetched_for_a_client_identifier_the_path_refuses() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};
        let mock_server = MockServer::start().await;
        // The mock verifies on drop that nothing fetched the `request_uri`.
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("eyJ9.e30."))
            .expect(0)
            .mount(&mock_server)
            .await;
        let request = |client_id: &str| {
            format!(
                "openid://?client_id={}&request_uri={}",
                encoded(client_id),
                encoded(&format!("{}/request", mock_server.uri()))
            )
        };
        let provider = provider().with_http_client(reqwest::Client::new());
        let trust =
            crate::X509Trust::new(crate::x509::X509Resolver::from_pem(include_str!("../tests/x509/root.pem")).unwrap());

        for client_id in [
            "x509_san_dns:verifier.example",
            "x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk",
            FEDERATION_CLIENT_ID,
        ] {
            assert!(
                provider.validate_request(request(client_id)).await.is_err(),
                "{client_id}"
            );
        }
        for client_id in [
            "x509_san_dns:verifier.example",
            "verifier_attestation:verifier.example",
            "redirect_uri:https://verifier.example/cb",
        ] {
            let keys_of = async |_: String| -> Result<JwkSet> { panic!("keys looked up for {client_id}") };
            assert!(
                provider
                    .validate_request_with_keys(request(client_id), keys_of)
                    .await
                    .is_err(),
                "{client_id}"
            );
        }
        for client_id in [
            "did:test:123",
            FEDERATION_CLIENT_ID,
            "x509_san_dns:verifier_example",
            "x509_san_dns:*.verifier.example",
            "x509_hash:not-a-hash",
        ] {
            assert!(
                provider
                    .validate_request_with_x509(request(client_id), &trust)
                    .await
                    .is_err(),
                "{client_id}"
            );
        }
    }

    #[tokio::test]
    async fn a_request_object_by_reference_is_verified_with_the_keys_of_its_client() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{method, path},
        };
        let (request_object, jwks) = federation_request_object(FEDERATION_CLIENT_ID).await;
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/request"))
            .respond_with(ResponseTemplate::new(200).set_body_string(request_object))
            .expect(1)
            .mount(&mock_server)
            .await;
        let request = format!(
            "openid://?client_id={}&request_uri={}",
            encoded(FEDERATION_CLIENT_ID),
            encoded(&format!("{}/request", mock_server.uri()))
        );

        let authorization_request = provider()
            .with_http_client(reqwest::Client::new())
            .validate_request_with_keys(request, async |_| Ok(jwks))
            .await
            .unwrap();

        assert_eq!(authorization_request.body.client_id, FEDERATION_CLIENT_ID);
    }

    #[tokio::test]
    async fn a_request_object_signed_with_another_key_than_its_client_published_is_refused() {
        let (request_object, mut jwks) = federation_request_object(FEDERATION_CLIENT_ID).await;
        let kid = jwks.keys[0].common.key_id.clone();
        jwks.keys[0] = oid4vc_core::jwt::public_jwk(&[7u8; 32], Algorithm::EdDSA).unwrap();
        jwks.keys[0].common.key_id = kid;

        let error = with_keys(by_value(FEDERATION_CLIENT_ID, &request_object), jwks)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("InvalidSignature"), "{error:#}");

        // Nor is the `kid` resolved by the subject when the keys are the caller's.
        let error = with_keys(by_value(FEDERATION_CLIENT_ID, &request_object), JwkSet { keys: vec![] })
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("No key"), "{error}");
    }

    #[tokio::test]
    async fn a_request_object_of_another_client_than_the_request_names_is_refused() {
        let (request_object, jwks) = federation_request_object("openid_federation:https://other.example").await;

        let error = with_keys(by_value(FEDERATION_CLIENT_ID, &request_object), jwks)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("Client id mismatch"), "{error}");
    }

    #[tokio::test]
    async fn a_request_object_is_refused_before_its_keys_are_looked_up_when_its_typ_is_not_a_request_objects() {
        let (request_object, _) = signed_request_object(FEDERATION_CLIENT_ID, "JWT", serde_json::json!({})).await;

        let error = provider()
            .validate_request_with_keys(
                by_value(FEDERATION_CLIENT_ID, &request_object),
                async |_| -> Result<JwkSet> { panic!("no keys are looked up for a JWT that is no Request Object") },
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("typ"), "{error}");
    }

    #[tokio::test]
    async fn a_request_object_valid_now_is_accepted_whatever_its_iss() {
        let now = chrono::Utc::now().timestamp();
        // OpenID4VP 1.0, Section 5: the Wallet MUST ignore `iss`.
        for iss in [
            FEDERATION_CLIENT_ID,
            "https://verifier.example",
            "https://other.example",
        ] {
            // An `nbf` within the leeway is accepted, for a wallet clock running behind.
            let claims = serde_json::json!({ "iss": iss, "exp": now + 60, "nbf": now + 30 });
            let (request_object, jwks) =
                signed_request_object(FEDERATION_CLIENT_ID, "oauth-authz-req+jwt", claims).await;
            assert!(
                with_keys(by_value(FEDERATION_CLIENT_ID, &request_object), jwks)
                    .await
                    .is_ok(),
                "{iss}"
            );
        }
    }

    #[tokio::test]
    async fn a_request_object_expired_or_not_valid_yet_is_refused() {
        let now = chrono::Utc::now().timestamp();
        for (claims, expected) in [
            (serde_json::json!({ "exp": now - 60 }), "expired"),
            (serde_json::json!({ "nbf": now + 3600, "exp": now + 7200 }), "`nbf`"),
        ] {
            let (request_object, jwks) =
                signed_request_object(FEDERATION_CLIENT_ID, "oauth-authz-req+jwt", claims.clone()).await;
            let error = with_keys(by_value(FEDERATION_CLIENT_ID, &request_object), jwks)
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{claims}: {error}");
        }
    }

    #[tokio::test]
    async fn a_request_object_with_parameters_repeated_outside_it_is_verified() {
        let (request_object, jwks) = federation_request_object(FEDERATION_CLIENT_ID).await;
        // RFC 9101, Section 5: parameters may be repeated outside the Request Object for OAuth 2.0 compatibility.
        let request = format!(
            "{}&response_type=id_token&redirect_uri={}&scope=openid",
            by_value(FEDERATION_CLIENT_ID, &request_object),
            encoded("https://verifier.example/cb")
        );
        assert!(request.parse::<AuthorizationRequest<Object>>().is_ok());

        assert!(with_keys(request, jwks).await.is_ok());
    }

    #[tokio::test]
    async fn a_request_with_its_parameters_in_the_open_has_no_keys_to_be_verified_with() {
        let request = "openid://?scope=openid&response_type=id_token\
            &client_id=openid_federation%3Ahttps%3A%2F%2Fverifier.example\
            &redirect_uri=https%3A%2F%2Fverifier.example%2Fcb&response_mode=direct_post\
            &client_metadata=%7B%22subject_syntax_types_supported%22%3A%5B%22did%3Atest%22%5D%7D&nonce=n";

        let error = provider()
            .validate_request_with_keys(request.to_string(), async |_| -> Result<JwkSet> {
                panic!("no keys are looked up for an unsigned request")
            })
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("no Request Object"), "{error}");
    }

    #[tokio::test]
    async fn a_federation_client_is_refused_where_no_keys_of_its_trust_chain_are_given() {
        // Signed, by a key the subject resolves, in the name of an Entity Identifier.
        let (request_object, _) = federation_request_object(FEDERATION_CLIENT_ID).await;
        let unsigned = "openid://?scope=openid&response_type=id_token\
            &client_id=openid_federation%3Ahttps%3A%2F%2Fverifier.example\
            &redirect_uri=https%3A%2F%2Fverifier.example%2Fcb&response_mode=direct_post\
            &client_metadata=%7B%22subject_syntax_types_supported%22%3A%5B%22did%3Atest%22%5D%7D&nonce=n";

        for request in [by_value(FEDERATION_CLIENT_ID, &request_object), unsigned.to_string()] {
            let error = provider().validate_request(request).await.unwrap_err().to_string();
            assert!(error.contains("Trust Chain"), "{error}");
        }
    }

    #[tokio::test]
    async fn a_request_object_of_a_did_client_is_refused_when_expired_or_not_valid_yet() {
        let now = chrono::Utc::now().timestamp();
        for (claims, expected) in [
            (serde_json::json!({ "exp": now - 60 }), Some("expired")),
            (
                serde_json::json!({ "nbf": now + 3600, "exp": now + 7200 }),
                Some("`nbf`"),
            ),
            // An `nbf` within the leeway is accepted, for a wallet clock running behind.
            (serde_json::json!({ "nbf": now + 30, "exp": now + 60 }), None),
            (serde_json::json!({}), None),
        ] {
            let (request_object, _) = signed_request_object(DID_CLIENT_ID, "oauth-authz-req+jwt", claims.clone()).await;
            let result = provider()
                .validate_request(by_value(DID_CLIENT_ID, &request_object))
                .await;
            match expected {
                Some(expected) => {
                    let error = result.unwrap_err().to_string();
                    assert!(error.contains(expected), "{claims}: {error}");
                }
                None => assert_eq!(result.unwrap().body.client_id, DID_CLIENT_ID, "{claims}"),
            }
        }
    }

    #[tokio::test]
    async fn a_did_signed_request_object_under_a_prefix_authenticated_otherwise_is_refused() {
        // Signed with a key of `did:test:123`, which the subject resolves, in the name of a client the `kid` does not
        // authenticate: with the DID after the prefix, and with another identifier.
        for client_id in [
            "x509_san_dns:did:test:123",
            "x509_hash:did:test:123",
            "verifier_attestation:did:test:123",
            "redirect_uri:did:test:123",
            "x509_san_dns:verifier.example",
            "x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk",
        ] {
            let (request_object, _) =
                signed_request_object(client_id, "oauth-authz-req+jwt", serde_json::json!({})).await;

            let error = provider()
                .validate_request(by_value(client_id, &request_object))
                .await
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("not authenticated by the key the `kid` names"),
                "{client_id}: {error}"
            );
        }
    }

    const OPEN_CLIENT_ID: &str = "https://verifier.example";

    /// The request followed by the parameters of a request in the open, with another `redirect_uri` and `nonce` than
    /// the Request Object of [`signed_request_object`] and a `state` it does not have.
    fn with_parameters_repeated_outside(request: &str) -> String {
        format!(
            "{request}&scope=openid&response_type=id_token&redirect_uri={}&response_mode=direct_post\
             &client_metadata={}&nonce=open&state=open",
            encoded("https://attacker.example/cb"),
            encoded(r#"{"subject_syntax_types_supported":["did:test"]}"#)
        )
    }

    #[tokio::test]
    async fn parameters_repeated_outside_a_request_object_are_ignored() {
        let (request_object, _) =
            signed_request_object(OPEN_CLIENT_ID, "oauth-authz-req+jwt", serde_json::json!({})).await;
        let request = with_parameters_repeated_outside(&by_value(OPEN_CLIENT_ID, &request_object));
        assert!(request.parse::<AuthorizationRequest<Object>>().is_ok());

        let authorization_request = provider().validate_request(request).await.unwrap();

        // RFC 9101, Section 6.3: "only use the parameters in the Request Object".
        assert_eq!(
            authorization_request.body.uri.uri().as_str(),
            "https://verifier.example/cb"
        );
        assert_eq!(authorization_request.body.extension["nonce"], "n-0S6_WzA2Mj");
        assert_eq!(authorization_request.body.state, None);
    }

    #[tokio::test]
    async fn parameters_repeated_outside_a_request_object_by_reference_are_ignored() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{method, path},
        };
        let (request_object, _) =
            signed_request_object(OPEN_CLIENT_ID, "oauth-authz-req+jwt", serde_json::json!({})).await;
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/request"))
            .respond_with(ResponseTemplate::new(200).set_body_string(request_object))
            .expect(1)
            .mount(&mock_server)
            .await;
        let request = with_parameters_repeated_outside(&format!(
            "openid://?client_id={}&request_uri={}",
            encoded(OPEN_CLIENT_ID),
            encoded(&format!("{}/request", mock_server.uri()))
        ));
        assert!(request.parse::<AuthorizationRequest<Object>>().is_ok());

        let authorization_request = provider()
            .with_http_client(reqwest::Client::new())
            .validate_request(request)
            .await
            .unwrap();

        assert_eq!(
            authorization_request.body.uri.uri().as_str(),
            "https://verifier.example/cb"
        );
        assert_eq!(authorization_request.body.extension["nonce"], "n-0S6_WzA2Mj");
        assert_eq!(authorization_request.body.state, None);
    }

    #[tokio::test]
    async fn a_forged_request_object_is_refused_when_parameters_are_repeated_outside_it() {
        let (request_object, _) =
            signed_request_object(OPEN_CLIENT_ID, "oauth-authz-req+jwt", serde_json::json!({})).await;
        let (_, signature) = request_object.rsplit_once('.').unwrap();
        let (forged, _) = signed_request_object(
            OPEN_CLIENT_ID,
            "oauth-authz-req+jwt",
            serde_json::json!({ "redirect_uri": "https://attacker.example/cb" }),
        )
        .await;
        let (forged, _) = forged.rsplit_once('.').unwrap();
        let forged = format!("{forged}.{signature}");

        let error = provider()
            .validate_request(with_parameters_repeated_outside(&by_value(OPEN_CLIENT_ID, &forged)))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("InvalidSignature"), "{error:#}");
    }

    #[tokio::test]
    async fn a_malformed_request_object_parameter_is_refused_with_parameters_in_the_open() {
        let open = with_parameters_repeated_outside(&format!("openid://?client_id={}", encoded(OPEN_CLIENT_ID)));
        // Neither a JWT nor a URL; the query parser turns JSON values into objects and arrays.
        for parameter in [
            "request_uri=not-a-url",
            "request_uri=%2Frelative",
            "request=%7B%22a%22%3A1%7D",
            "request=%5B1%5D",
        ] {
            let request = format!("{open}&{parameter}");
            assert!(request.parse::<AuthorizationRequest<Object>>().is_ok(), "{parameter}");

            assert!(provider().validate_request(request).await.is_err(), "{parameter}");
        }
    }

    /// The futures can be awaited where a `Send` future is needed, as in a wallet's reducers.
    #[allow(dead_code)]
    fn validation_futures_are_send(provider: &Provider, jwks: JwkSet, trust: &X509Trust) {
        fn send<T: Send>(_: T) {}
        send(provider.validate_request(String::new()));
        send(provider.validate_request_with_keys(String::new(), async move |_| Ok(jwks)));
        send(provider.validate_request_with_x509(String::new(), trust));
    }
}
