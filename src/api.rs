use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{FromRequestParts, Query, State},
    http::{StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::{Deserialize, Serialize};
use svod_kernel::{AppState, authz::caps::ADMIN, error::AppError, session::CurrentUser, telemetry};
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;

use crate::{
    graphql::{GraphqlAudit, GraphqlMode, OperationKind},
    scope::Category,
    store::{Audit, Entry, actor_id, valid_actor_id},
};

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/audit/events", get(list))
        .route("/audit/config", get(config).put(update))
}

#[derive(OpenApi)]
#[openapi(
    paths(list, config, update),
    components(schemas(
        Page,
        Entry,
        Config,
        Category,
        GraphqlMode,
        GraphqlAudit,
        OperationKind
    ))
)]
pub(crate) struct Api;

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[schema(as = AuditConfig)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Config {
    pub(crate) categories: Vec<Category>,
    pub(crate) graphql_mode: GraphqlMode,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub(crate) struct Filters {
    /// Exclusive cursor from `nextBefore` on the previous page.
    pub(crate) before: Option<i64>,
    pub(crate) limit: Option<i64>,
    pub(crate) category: Option<Category>,
    pub(crate) actor_id: Option<String>,
    /// HTTP response status. GraphQL application errors can use HTTP 200.
    pub(crate) status: Option<i16>,
    pub(crate) trace_id: Option<Uuid>,
    /// Inclusive UTC Unix milliseconds.
    pub(crate) from_ms: Option<i64>,
    /// Exclusive UTC Unix milliseconds.
    pub(crate) until_ms: Option<i64>,
}

impl Filters {
    fn limit(&self) -> Result<i64, AppError> {
        let limit = self.limit.unwrap_or(50);
        if !(1..=100).contains(&limit)
            || self.before.is_some_and(|id| id <= 0)
            || self
                .actor_id
                .as_deref()
                .is_some_and(|id| !valid_actor_id(id))
            || self
                .status
                .is_some_and(|status| !(100..=999).contains(&status))
            || [self.from_ms, self.until_ms]
                .into_iter()
                .flatten()
                .any(|ms| !(0..253_402_300_800_000).contains(&ms))
            || self
                .from_ms
                .zip(self.until_ms)
                .is_some_and(|(from, until)| from >= until)
        {
            return Err(AppError::BadRequest("Invalid audit event filters".into()));
        }
        Ok(limit)
    }
}

#[derive(Serialize, ToSchema)]
#[schema(as = AuditEventPage)]
#[serde(rename_all = "camelCase")]
struct Page {
    events: Vec<Entry>,
    next_before: Option<i64>,
}

struct Admin(String);

impl FromRequestParts<AppState> for Admin {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, AppError> {
        let Ok(CurrentUser(user)) = CurrentUser::from_request_parts(parts, state).await;
        let actor = actor_id(&user).ok_or(AppError::Unauthorized)?;
        if !user.can(ADMIN) {
            return Err(AppError::Forbidden);
        }
        Ok(Self(actor.to_owned()))
    }
}

// A successful config update writes its audit record in the same SQL statement.
#[derive(Clone)]
pub(crate) struct ConfigChanged;

fn audit(state: &AppState) -> Result<Arc<Audit>, Response> {
    state
        .get::<Audit>()
        .filter(|audit| audit.is_available())
        .ok_or_else(unavailable)
}

fn unavailable() -> Response {
    telemetry::count("audit", "api_unavailable", 1);
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({"error":"Audit storage is unavailable"})),
    )
        .into_response()
}

fn json<T: Serialize>(value: T) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Json(value)).into_response()
}

/// List audit events, newest ID first. Requires administrator access.
#[utoipa::path(get, path = "/api/v1/audit/events", tag = "Audit", operation_id = "listAuditEvents",
    params(Filters), responses((status = 200, body = Page), (status = 400), (status = 401), (status = 403), (status = 503)))]
async fn list(
    State(state): State<AppState>,
    _: Admin,
    Query(filters): Query<Filters>,
) -> Result<Response, Response> {
    let limit = filters.limit().map_err(IntoResponse::into_response)?;
    let mut events = audit(&state)?
        .list(filters, limit)
        .await
        .map_err(|_| unavailable())?;
    let next_before = if events.len() as i64 > limit {
        events.pop();
        events.last().map(|event| event.id)
    } else {
        None
    };
    Ok(json(Page {
        events,
        next_before,
    }))
}

/// Read the persisted audit configuration. Requires administrator access.
#[utoipa::path(get, path = "/api/v1/audit/config", tag = "Audit", operation_id = "getAuditConfig",
    responses((status = 200, body = Config), (status = 401), (status = 403), (status = 503)))]
async fn config(State(state): State<AppState>, _: Admin) -> Result<Response, Response> {
    let config = audit(&state)?.config().await.map_err(|_| unavailable())?;
    Ok(json(config))
}

/// Replace audit categories and the GraphQL capture mode. Requires administrator access.
#[utoipa::path(put, path = "/api/v1/audit/config", tag = "Audit", operation_id = "putAuditConfig",
    request_body = Config,
    responses((status = 200, body = Config), (status = 400), (status = 401), (status = 403), (status = 413), (status = 415), (status = 422), (status = 503)))]
async fn update(
    State(state): State<AppState>,
    Admin(actor): Admin,
    Json(config): Json<Config>,
) -> Result<Response, Response> {
    if config
        .categories
        .iter()
        .enumerate()
        .any(|(i, category)| config.categories[..i].contains(category))
    {
        return Err(AppError::BadRequest("Audit categories must be unique".into()).into_response());
    }
    let trace_id = telemetry::trace_id().unwrap_or_else(Uuid::new_v4);
    let config = audit(&state)?
        .update(config, &actor, trace_id)
        .await
        .map_err(|_| unavailable())?;
    let mut response = json(config);
    response.extensions_mut().insert(ConfigChanged);
    Ok(response)
}

#[cfg(test)]
mod tests {
    use axum::{body::Body, http::Request};
    use svod_kernel::{
        authz::{RoleDef, RoleModel},
        domain::access::{AuthUser, Role},
        platform::Platform,
        session::SessionUser,
    };
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn audit_routes_check_roles_before_accessing_storage() -> anyhow::Result<()> {
        let model = Arc::new(RoleModel {
            roles: vec![RoleDef {
                id: "operator",
                label_ru: "Operator",
                label_en: "Operator",
                clearance: 1,
                caps: &[ADMIN],
            }],
            anonymous: "guest",
            default: "member",
        });
        let mut platform = Platform::new();
        platform.provide(model.clone());
        let state = Arc::new(platform);
        let app = crate::layer(routes().with_state(state.clone()), &state);
        for (method, path) in [
            ("GET", "/audit/events"),
            ("GET", "/audit/config"),
            ("PUT", "/audit/config"),
        ] {
            for (role, expected) in [
                (None, StatusCode::UNAUTHORIZED),
                (Some("member"), StatusCode::FORBIDDEN),
                (Some("operator"), StatusCode::SERVICE_UNAVAILABLE),
            ] {
                let mut request = Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"categories":[],"graphqlMode":"metadata"}"#))?;
                if let Some(role) = role {
                    let mut user = AuthUser::guest(Some(model.clone()));
                    user.uid = "actor".to_owned();
                    user.role = Role::new(role);
                    request.extensions_mut().insert(SessionUser(user));
                }
                let response = app.clone().oneshot(request).await?;
                assert_eq!(response.status(), expected, "{method} {path}, {role:?}");
            }
        }
        Ok(())
    }
}
