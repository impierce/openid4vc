use std::time::Duration;

use crate::{managers::credential_issuer::CredentialIssuerManager, storage::Storage};
use anyhow::Result;
use axum::{
    Form, Json, Router,
    extract::{DefaultBodyLimit, RawForm, State},
    http::{Method, StatusCode, header::CONTENT_TYPE},
    response::{AppendHeaders, IntoResponse},
    routing::{get, post},
};
use axum_auth::AuthBearer;
use oid4vc_core::{Validator, utils::form_urlencoded::from_form_urlencoded_string};
use oid4vci::{
    credential_request::{CredentialIdentifierOrCredentialConfigurationId, CredentialRequest},
    errors::{CredentialErrorResponse, ErrorStatusCode, OID4VCError},
    notification_request::NotificationRequest,
    token_request::TokenRequest,
};
use tokio::task::JoinHandle;
use tower_http::cors::AllowOrigin;

// TODO: everything in this file is only used for testing purposes, so it should be moved to a test module.

/// The largest request body an endpoint reads, in bytes: 2 MiB, which is what `axum` reads when no limit is set. A
/// longer request is answered with `413 Payload Too Large`. A Credential Request whose key proof carries an ML-DSA-87
/// key, the largest there is here, is about 11 kB.
const MAX_REQUEST_BODY: usize = 2 * 1024 * 1024;

pub struct Server<S>
where
    S: Storage,
{
    pub credential_issuer_manager: CredentialIssuerManager<S>,
    pub server: Option<JoinHandle<()>>,
    pub extension: Option<Router<CredentialIssuerManager<S>>>,
    pub detached: bool,
}

impl<S: Storage + Clone + 'static> Server<S> {
    pub fn setup(
        credential_issuer_manager: CredentialIssuerManager<S>,
        extension: Option<Router<CredentialIssuerManager<S>>>,
    ) -> Result<Self> {
        Ok(Self {
            credential_issuer_manager,
            server: None,
            extension,
            detached: false,
        })
    }

    pub fn detached(mut self, detached: bool) -> Self {
        self.detached = detached;
        self
    }

    pub async fn start_server(&mut self) -> Result<()> {
        let credential_issuer_manager = self.credential_issuer_manager.clone();
        let listener = credential_issuer_manager.listener.try_clone()?;
        let extension = self.extension.take();

        listener.set_nonblocking(true)?;
        let listener = tokio::net::TcpListener::from_std(listener)?;

        let app = Router::new()
            .route(
                "/.well-known/oauth-authorization-server",
                get(oauth_authorization_server),
            )
            .route("/.well-known/openid-credential-issuer", get(openid_credential_issuer))
            .route("/credential_offer", get(credential_offer))
            .route("/par", post(par))
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .route("/credential", post(credential))
            .route("/notification", post(notification))
            .merge(extension.unwrap_or_default())
            .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY))
            .layer(
                tower_http::cors::CorsLayer::new()
                    .allow_methods([Method::GET, Method::POST])
                    .allow_origin(AllowOrigin::any())
                    .allow_headers([CONTENT_TYPE])
                    .max_age(Duration::from_secs(3600)),
            )
            .with_state(credential_issuer_manager);
        let server = async move { axum::serve(listener, app).await.expect("Failed to start server.") };

        if self.detached {
            self.server.replace(tokio::spawn(server));
        } else {
            server.await
        }
        Ok(())
    }

    pub fn stop_server(&mut self) -> Result<()> {
        self.server
            .as_ref()
            .ok_or(anyhow::anyhow!("Server not started."))?
            .abort();
        Ok(())
    }
}

async fn oauth_authorization_server<S: Storage>(
    State(credential_issuer_manager): State<CredentialIssuerManager<S>>,
) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(
            credential_issuer_manager
                .credential_issuer
                .authorization_server_metadata,
        ),
    )
}

async fn openid_credential_issuer<S: Storage>(
    State(credential_issuer_manager): State<CredentialIssuerManager<S>>,
) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(credential_issuer_manager.credential_issuer.metadata),
    )
}

async fn credential_offer<S: Storage>(
    State(credential_issuer_manager): State<CredentialIssuerManager<S>>,
) -> impl IntoResponse {
    match credential_issuer_manager.credential_offer() {
        Ok(credential_offer) => (StatusCode::OK, Json(credential_offer)).into_response(),
        // No Credential Configuration is left to offer: none lists a key proof algorithm the Credential Issuer takes.
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json("No Credential Offer can be made"),
        )
            .into_response(),
    }
}

async fn par<S: Storage>(
    State(credential_issuer_manager): State<CredentialIssuerManager<S>>,
    Form(_pushed_authorization_request): Form<serde_json::Value>,
) -> impl IntoResponse {
    match credential_issuer_manager.storage.get_pushed_authorization_response() {
        Some(response) => (StatusCode::CREATED, Json(response)).into_response(),
        None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn authorize<S: Storage>(
    State(credential_issuer_manager): State<CredentialIssuerManager<S>>,
    Form(_authorization_request): Form<serde_json::Value>,
) -> impl IntoResponse {
    // TODO: should be 302 Found + implement proper error response.
    match credential_issuer_manager.storage.get_authorization_response() {
        Some(response) => (StatusCode::OK, Json(response)).into_response(),
        None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn token<S: Storage>(
    State(credential_issuer_manager): State<CredentialIssuerManager<S>>,
    RawForm(body): RawForm,
) -> impl IntoResponse {
    // Not `Form`: `serde_urlencoded` cannot decode `authorization_details`, which comes as JSON. `RawForm` still
    // rejects a body that is not `application/x-www-form-urlencoded`.
    let Some(token_request) = std::str::from_utf8(&body)
        .ok()
        .and_then(|body| from_form_urlencoded_string::<TokenRequest>(body).ok())
    else {
        return (
            StatusCode::BAD_REQUEST,
            AppendHeaders([("Cache-Control", "no-store")]),
            Json("Invalid token request"),
        )
            .into_response();
    };
    match credential_issuer_manager.storage.get_token_response(token_request) {
        Some(token_response) => (
            StatusCode::OK,
            AppendHeaders([("Cache-Control", "no-store")]),
            Json(token_response),
        )
            .into_response(),
        // TODO: handle error response
        _ => (
            StatusCode::BAD_REQUEST,
            AppendHeaders([("Cache-Control", "no-store")]),
            Json("Pre-authorized code not found"),
        )
            .into_response(),
    }
}

async fn credential<S: Storage>(
    State(credential_issuer_manager): State<CredentialIssuerManager<S>>,
    AuthBearer(access_token): AuthBearer,
    Json(credential_request): Json<CredentialRequest>,
) -> impl IntoResponse {
    // TODO: The error responses here should be the ones described here: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-credential-error-response
    let credential_configuration_id = match credential_request.credential_identifier_or_credential_configuration_id {
        CredentialIdentifierOrCredentialConfigurationId::CredentialIdentifier(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "invalid_credential_request" })),
            )
                .into_response();
        }
        CredentialIdentifierOrCredentialConfigurationId::CredentialConfigurationId(credential_configuration_id) => {
            credential_configuration_id
        }
    };

    // Every Credential Configuration is issued bound to a key here, so a request without `proofs` is refused:
    // `invalid_proof`, "if the field is missing" (OpenID4VCI 1.0, Section 8.3.1.2).
    let Some(proofs) = credential_request.proofs else {
        let error = OID4VCError::new(CredentialErrorResponse::InvalidProof);
        return (error.error.status_code(), Json(error)).into_response();
    };

    // The proofs are validated for the Credential Configuration asked for: one that binds to a JWK takes a proof
    // that names its key by `jwk`, an Ed25519, a P-256 or an ML-DSA key. They have to be signed with an algorithm
    // this issuer takes key proofs in.
    let validated_proofs = match credential_issuer_manager
        .credential_issuer
        .validate_proofs_for_configuration(
            proofs,
            Validator::Subject(credential_issuer_manager.credential_issuer.subject.clone()),
            &credential_configuration_id,
            &credential_issuer_manager.proof_signing_algorithms,
        )
        .await
    {
        Ok(proofs) if !proofs.is_empty() => proofs,
        Ok(_) => return (StatusCode::BAD_REQUEST, Json("No valid proofs provided")).into_response(),
        Err(_) => return (StatusCode::BAD_REQUEST, Json("Invalid proofs")).into_response(),
    };
    // The credential is bound to the key the first proof was verified with, not to a claim of the proof: its `iss` is
    // the Wallet's `client_id` and absent after anonymous access (OpenID4VCI 1.0, Appendix F.1). One credential is
    // issued, which the Credential Issuer may decide (Section 8.3).
    let proof_key = validated_proofs
        .into_iter()
        .next()
        .expect("checked to be non-empty")
        .key;

    match credential_issuer_manager.storage.get_credential_response(
        access_token,
        credential_configuration_id,
        proof_key,
        credential_issuer_manager
            .credential_issuer
            .metadata
            .credential_issuer
            .url(),
        credential_issuer_manager.credential_issuer.subject.clone(),
    ) {
        Some(credential_response) => (
            StatusCode::OK,
            AppendHeaders([("Cache-Control", "no-store")]),
            Json(credential_response),
        )
            .into_response(),
        None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn notification(
    AuthBearer(_access_token): AuthBearer,
    Json(_notification_request): Json<NotificationRequest>,
) -> impl IntoResponse {
    StatusCode::NO_CONTENT
}
