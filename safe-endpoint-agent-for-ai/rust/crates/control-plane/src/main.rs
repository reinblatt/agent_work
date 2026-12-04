mod admin;
mod app;
mod catalog;
mod console;
mod db;
mod deployments;
mod handlers;
mod hardening;
mod inventory;
mod logging;
mod jobs;
mod nvd;
mod ops;
mod rbac;
mod tools;

use app::{ApiError, AppState, Config};
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use axum::{middleware, Router};
use logging::{init_logger, request_log};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

async fn fallback() -> ApiError {
    ApiError::not_found("not found")
}

pub async fn correlation_id_middleware(
    State(state): State<Arc<AppState>>,
    request: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    let correlation_id = logging::new_correlation_id();
    let method = request.method().to_string();
    let path = request.uri().path().to_string();
    let response = next.run(request).await;
    let status = response.status().as_u16();
    request_log(&state.config, logging::RequestLog {
        method,
        path,
        status,
        duration_ms: 0,
        correlation_id,
        agent_id: None,
    });
    response
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = Config::load();
    config.validate()?;
    logging::init_logger(&config)?;
    let conn = db::open_and_init(&config.db_path)?;
    let state = Arc::new(AppState {
        db: Mutex::new(conn),
        config: config.clone(),
    });
    let app = Router::new()
        .route("/", get(handlers::index))
        .route("/index.html", get(handlers::index))
        .route("/console/{asset}", get(handlers::console_asset))
        .route("/health", get(handlers::health))
        .route("/ready", get(handlers::health))
        .route("/agent/enroll", post(handlers::enroll))
        .route("/agent/heartbeat", post(handlers::heartbeat))
        .route("/agent/jobs", get(handlers::agent_jobs))
        .route("/agent/jobs/submit", post(handlers::submit_job))
        .route(
            "/agent/jobs/pending-approvals",
            get(handlers::pending_approvals),
        )
        .route("/agent/jobs/{job_id}/approve", post(handlers::approve_job))
        .route("/agent/jobs/{job_id}/result", post(handlers::job_result))
        .route("/jobs", get(handlers::jobs_list))
        .route("/mcp/tools", get(handlers::mcp_tools))
        .route("/mcp/call", post(handlers::mcp_call))
        .route("/mcp/result/{job_id}", get(handlers::mcp_result))
        .route("/assets", get(handlers::assets))
        .route(
            "/assets/{asset_id}/vulnerabilities",
            get(handlers::asset_vulnerabilities),
        )
        .route("/vulnerabilities", get(handlers::vulnerabilities_list))
        .route(
            "/vulnerabilities/refresh",
            post(handlers::refresh_vulnerabilities),
        )
        .route("/patches", get(handlers::patches_list))
        .route("/patches/{patch_id}/apply", post(handlers::patch_apply))
        .route("/patches/{patch_id}/rollback", post(handlers::patch_rollback))
        .route("/shirudo/upatches", get(handlers::shirudo_upatches))
        .route("/shirudo/status", get(handlers::shirudo_status_endpoint))
        .route(
            "/shirudo/attestation/{asset_id}",
            get(handlers::shirudo_attestation),
        )
        .route(
            "/shirudo/upatches/{upatch_id}/deploy",
            post(handlers::shirudo_deploy),
        )
        .route("/audit/log", get(handlers::audit_log))
        .route("/agents", get(handlers::agents_list))
        .route("/users", get(admin::users_list).post(admin::users_create))
        .route("/users/keys", get(admin::api_keys_list).post(admin::api_keys_create))
        .route("/users/keys/{key_id}", post(admin::api_keys_revoke))
        .route("/roles", get(admin::roles_list))
        .route("/organizations", get(admin::organizations_list))
        .route("/health/ready", get(ops::health_ready))
        .route("/metrics", get(ops::metrics))
        .route("/backup", post(ops::backup))
        .route("/restore", post(ops::restore))
        .route(
            "/deployments/targets",
            get(deployments::targets_list).post(deployments::targets_register),
        )
        .route(
            "/deployments/targets/{target_id}/deploy",
            post(deployments::deploy_agent),
        )
        .route("/deployments", get(deployments::deployments_list))
        .route("/deployments/{deployment_id}", get(deployments::deployment_status))
        .fallback(fallback)
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rbac::rbac_middleware,
        ))
        .layer(middleware::from_fn(hardening::rate_limit))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            correlation_id_middleware,
        ))
        .layer(middleware::from_fn(hardening::security_headers))
        .with_state(state);
    let address = SocketAddr::from(([0, 0, 0, 0], config.port));
    if config.tls {
        let tls_config = axum_server::tls_rustls::RustlsConfig::from_pem_file(
            &config.cert,
            &config.key,
        )
        .await?;
        axum_server::bind_rustls(address, tls_config)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await?;
    } else {
        let listener = tokio::net::TcpListener::bind(address).await?;
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await?;
    }
    Ok(())
}
