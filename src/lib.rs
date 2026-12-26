mod api;
mod graphql;
mod scope;
mod store;

use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    extract::{FromRequestParts, Request, State},
    middleware::{self, Next},
    response::Response,
};
use svod_kernel::{
    AppState,
    migrations::Migration,
    platform::{Platform, Port},
    plugin::{Plugin, PluginManifest},
    session::{CurrentUser, SessionUser, bearer_token},
    storage::Storage,
    telemetry,
};
use utoipa::OpenApi;
use uuid::Uuid;

use store::{Audit, Event};

pub struct AuditPlugin;

#[async_trait::async_trait]
impl Plugin for AuditPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "audit",
            name: "Audit Log",
            version: env!("CARGO_PKG_VERSION"),
            kernel: "0.4",
            deps: &[],
            default_enabled: true,
            requires: &[Storage::NAME],
            provides: &[Audit::NAME],
            features: &["audit"],
        }
    }

    fn migrations(&self) -> &'static [Migration] {
        const MIGRATIONS: &[Migration] = &[Migration::new(
            "001_initial",
            include_str!("../migrations/initial.sql"),
        )];
        MIGRATIONS
    }

    async fn provide_ports(&self, platform: &mut Platform) -> anyhow::Result<()> {
        let pool = platform
            .get::<Storage>()
            .and_then(|storage| storage.pool().cloned());
        platform.provide(Arc::new(Audit::new(pool).await));
        Ok(())
    }

    fn routes(&self) -> Router<AppState> {
        api::routes()
    }

    fn openapi(&self) -> Option<utoipa::openapi::OpenApi> {
        Some(api::Api::openapi())
    }
}

/// Attach inside the host's session, security and request-correlation layers.
/// Requests are never rejected because audit storage is unavailable or saturated.
pub fn layer(router: Router, state: &AppState) -> Router {
    match state.get::<Audit>().filter(|audit| audit.is_available()) {
        Some(audit) => router.layer(middleware::from_fn_with_state(
            (state.clone(), audit),
            record,
        )),
        None => router,
    }
}

/// Wait for queued audit writes after the host stops accepting requests.
pub async fn flush(state: &AppState) -> anyhow::Result<()> {
    match state.get::<Audit>() {
        Some(audit) => audit.flush().await,
        None => Ok(()),
    }
}

async fn record(
    State((state, audit)): State<(AppState, Arc<Audit>)>,
    request: Request,
    next: Next,
) -> Response {
    let Some(ev) = scope::from_request(&request) else {
        return next.run(request).await;
    };
    let Some(policy) = audit.policy(ev.category) else {
        return next.run(request).await;
    };
    let scope::Scope {
        category,
        method,
        scope,
        action,
        graphql,
    } = ev;
    let scope = scope.to_owned();
    let (mut parts, mut body) = request.into_parts();
    let actor = if let Some(user) = parts.extensions.get::<SessionUser>() {
        store::actor_id(&user.0).map(str::to_owned)
    } else if bearer_token(&parts.headers).is_some() {
        // Attribution must not inherit the latency of an unavailable bearer resolver.
        match tokio::time::timeout(
            Duration::from_millis(100),
            CurrentUser::from_request_parts(&mut parts, &state),
        )
        .await
        {
            Ok(Ok(CurrentUser(user))) => store::actor_id(&user).map(str::to_owned),
            Err(_) => {
                telemetry::count("audit", "actor_resolution_timeout", 1);
                None
            }
        }
    } else {
        None
    };
    let trace_id = telemetry::trace_id().unwrap_or_else(Uuid::new_v4);
    let capture = if graphql {
        let (wrapped, capture) = graphql::Capture::wrap(body);
        body = wrapped;
        Some(capture)
    } else {
        None
    };
    let response = next.run(Request::from_parts(parts, body)).await;
    if response.extensions().get::<api::ConfigChanged>().is_some() {
        return response;
    }
    let occurred_ms = store::now_ms();
    let graphql = capture
        .and_then(|capture| capture.lock().ok()?.details(policy.mode))
        .and_then(|details| serde_json::to_value(details).ok());
    audit.enqueue(Event {
        category,
        method,
        scope,
        action,
        actor,
        status: response.status().as_u16() as i16,
        trace_id,
        graphql,
        revision: policy.revision,
        occurred_ms,
    });
    response
}
