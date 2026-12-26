use axum::{
    extract::{MatchedPath, Request},
    http::Method,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

macro_rules! categories {
    ($($category:ident => $name:literal),+ $(,)?) => {
        #[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ToSchema, Debug)]
        #[schema(as = AuditCategory)]
        #[serde(rename_all = "snake_case")]
        pub(crate) enum Category { $($category),+ }

        impl Category {
            pub(crate) fn as_str(self) -> &'static str {
                match self { $(Self::$category => $name),+ }
            }

            pub(crate) fn parse(value: &str) -> Option<Self> {
                match value { $($name => Some(Self::$category),)+ _ => None }
            }
        }
    };
}

categories! {
    PluginLifecycle => "plugin_lifecycle",
    SettingsPermissions => "settings_permissions",
    Publication => "publication",
    ParsingRun => "parsing_run",
    Auth => "auth",
    ExplicitQuery => "explicit_query",
    OrdinaryRead => "ordinary_read",
    Export => "export",
}

pub(crate) struct Scope<'a> {
    pub(crate) category: Category,
    pub(crate) method: &'static str,
    pub(crate) scope: &'a str,
    pub(crate) action: &'static str,
    pub(crate) graphql: bool,
}

pub(crate) fn from_request(request: &Request) -> Option<Scope<'_>> {
    let matched = request.extensions().get::<MatchedPath>()?.as_str();
    let route = matched
        .strip_prefix("/api/v1")
        .filter(|route| route.starts_with('/'))
        .unwrap_or(matched);
    let method = match *request.method() {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::PATCH => "PATCH",
        Method::DELETE => "DELETE",
        _ => return None,
    };
    let (category, action) = classify(method, route, request.uri().path());
    Some(Scope {
        category,
        method,
        scope: route,
        action,
        graphql: method == "POST" && matches!(route, "/graphql" | "/ui/connections/{id}/graphql"),
    })
}

fn classify(method: &str, route: &str, path: &str) -> (Category, &'static str) {
    use Category::*;
    if matches!(
        route.split('/').nth(1),
        Some("auth" | "oauth" | "tokens" | "setup")
    ) || route.starts_with("/me/sessions")
        || route.ends_with("/sessions")
        || route.ends_with("/logins")
        || route == "/admin/users/{id}/password"
    {
        return (
            Auth,
            if matches!(method, "GET" | "HEAD") {
                "inspect"
            } else {
                "authenticate_or_manage"
            },
        );
    }
    if matches!(
        route,
        "/plugin-host/connections/{id}/commands/{name}" | "/ui/connections/{id}/commands/{name}"
    ) && method == "POST"
    {
        let command = path.rsplit('/').next().unwrap_or_default();
        let command = percent_encoding::percent_decode_str(command).decode_utf8();
        return match command.as_deref() {
            Ok("export") => (Export, "export"),
            Ok("publish") => (Publication, "publish"),
            Ok("unpublish" | "revoke") => (Publication, "revoke"),
            Ok("rollback") => (Publication, "rollback"),
            Ok("parse") => (ParsingRun, "parse"),
            Ok("run" | "execute") => (ParsingRun, "run"),
            Ok("begin" | "ingest" | "abort" | "maintain") => (ParsingRun, "ingest"),
            Ok("define" | "configure") => (SettingsPermissions, "configure"),
            _ => (ParsingRun, "command"),
        };
    }
    if route
        .split('/')
        .any(|part| matches!(part, "audit" | "settings" | "rbac" | "access"))
        || route.starts_with("/admin/")
    {
        return (
            SettingsPermissions,
            if matches!(method, "GET" | "HEAD") {
                "inspect"
            } else {
                "configure"
            },
        );
    }
    if matches!(method, "GET" | "HEAD") {
        return if route
            .split('/')
            .any(|p| matches!(p, "export" | "exports" | "download"))
        {
            (Export, "export")
        } else {
            (OrdinaryRead, "read")
        };
    }
    if route == "/plugin-host/connections/{id}" {
        return (
            PluginLifecycle,
            if method == "DELETE" {
                "deactivate"
            } else {
                "activate"
            },
        );
    }
    if let Some(tail) = route.strip_prefix("/plugin-host/connections/{id}/") {
        let action = match tail {
            "start" => "start",
            "stop" => "stop",
            "restart" => "restart",
            "reinstall" => "reinstall",
            "update" => "update",
            "rollback" => "rollback",
            _ => return (SettingsPermissions, "configure"),
        };
        return (PluginLifecycle, action);
    }
    if route.starts_with("/plugin-host/packages") {
        return (PluginLifecycle, "install");
    }
    if route == "/objects/{id}/versions/{version_id}/actions"
        || route
            .split('/')
            .any(|p| matches!(p, "publish" | "unpublish" | "publication"))
    {
        return (Publication, "change_publication");
    }
    if route
        .split('/')
        .any(|p| matches!(p, "export" | "exports" | "download"))
        || (route == "/extensions/{id}/{name}/{variant}"
            && path.split('/').nth_back(1).is_some_and(|name| {
                percent_encoding::percent_decode_str(name)
                    .decode_utf8()
                    .as_deref()
                    == Ok("exports")
            }))
    {
        return (Export, "export");
    }
    if matches!(
        route,
        "/graphql"
            | "/graphql/saved/{name}/execute"
            | "/graphql/report/jobs"
            | "/extensions/{id}/{name}/{variant}"
            | "/ui/connections/{id}/query"
            | "/ui/connections/{id}/graphql"
            | "/history/{id}/{name}/{variant}/read"
    ) {
        return (ExplicitQuery, "query");
    }
    if route.split('/').any(|p| {
        matches!(
            p,
            "parse" | "run" | "snapshot" | "import" | "imports" | "archive" | "retry"
        )
    }) {
        return (ParsingRun, "run");
    }
    (SettingsPermissions, "change")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn matched_route_keeps_user_path_and_query_values_out_of_scope() -> anyhow::Result<()> {
        use axum::{
            Router,
            body::{Body, to_bytes},
            routing::post,
        };
        use tower::ServiceExt;

        let router = Router::new().nest(
            "/api/v1",
            Router::new().route(
                "/plugin-host/connections/{id}/commands/{name}",
                post(|request: Request| async move {
                    from_request(&request).map_or_else(String::new, |scope| {
                        format!(
                            "{} {} {}",
                            scope.category.as_str(),
                            scope.action,
                            scope.scope
                        )
                    })
                }),
            ),
        );
        let response = router.oneshot(
            Request::post("/api/v1/plugin-host/connections/private-id/commands/export?token=private-token")
                .body(Body::empty())?,
        ).await?;
        let body = to_bytes(response.into_body(), 256).await?;
        assert_eq!(
            body.as_ref(),
            b"export export /plugin-host/connections/{id}/commands/{name}"
        );
        Ok(())
    }

    #[test]
    fn writes_and_explicit_queries_do_not_share_the_ordinary_read_toggle() {
        use Category::*;
        let cases = [
            (
                "PUT",
                "/plugin-host/connections/{id}",
                "/api/v1/plugin-host/connections/not-persisted",
                PluginLifecycle,
            ),
            (
                "PATCH",
                "/plugin-host/connections/{id}/settings",
                "",
                SettingsPermissions,
            ),
            (
                "POST",
                "/plugin-host/connections/{id}/commands/{name}",
                "/api/v1/plugin-host/connections/source/commands/publish",
                Publication,
            ),
            ("POST", "/auth/login", "", Auth),
            (
                "POST",
                "/plugin-host/connections/{id}/commands/{name}",
                "/api/v1/plugin-host/connections/source/commands/run",
                ParsingRun,
            ),
            (
                "POST",
                "/plugin-host/connections/{id}/commands/{name}",
                "/api/v1/plugin-host/connections/source/commands/%65xport",
                Export,
            ),
            (
                "POST",
                "/extensions/{id}/{name}/{variant}",
                "/api/v1/extensions/datasets/projects/page",
                ExplicitQuery,
            ),
            (
                "POST",
                "/extensions/{id}/{name}/{variant}",
                "/api/v1/extensions/reports/exports/from_rows",
                Export,
            ),
            ("POST", "/graphql", "", ExplicitQuery),
            ("POST", "/ui/connections/{id}/graphql", "", ExplicitQuery),
            (
                "POST",
                "/ui/connections/{id}/commands/{name}",
                "/api/v1/ui/connections/source/commands/export",
                Export,
            ),
            ("GET", "/objects/{id}", "", OrdinaryRead),
        ];
        for (method, route, path, expected) in cases {
            assert_eq!(
                classify(method, route, path).0,
                expected,
                "{method} {route}"
            );
        }
    }
}
