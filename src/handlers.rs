// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:SecOps
// SPDX-License-Identifier: Apache-2.0

//! HTTP surface for Serv8:SecOps (`DESIGN.md` section 4).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use serv8::secops::contracts::{events, CaseState, ContainmentState, Verdict};

use crate::store;

/// Shared handler state.
#[derive(Clone)]
pub struct AppState {
    /// The capped pool, owned by the shell.
    pub pool: PgPool,
    /// The ShellConfig, needed for token verification.
    pub shell_config: Arc<sentin8::shell::ShellConfig>,
    /// Workload registry for the certificate-first path.
    pub workload_registry: sentin8::auth::workload_registry::WorkloadMap,
    /// The Shield policy engine.
    pub policy: Arc<sentin8::shield::PolicyEngine>,
    /// The shared policy admin surface.
    pub admin: sentin8::shield::admin::SharedAdminState,
}

impl sentin8::shield::admin::HasPolicyAdmin for AppState {
    fn policy_admin(&self) -> &sentin8::shield::admin::SharedAdminState {
        &self.admin
    }
}

/// Standard database error mapping - never leaks SQL internals.
pub(crate) fn err_db<E: std::fmt::Display>(e: E) -> (StatusCode, String) {
    // The cause is logged, not discarded: a swallowed error turned every
    // storage failure into an opaque 500 and made the defect invisible in the
    // service log. The response body stays generic; the operator keeps the
    // reason.
    tracing::error!(error = %e, "database error");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "database error".to_string(),
    )
}

/// Liveness probe.
#[utoipa::path(get, path = "/v1/health", tag = "health",
    responses((status = 200, description = "Service is alive")))]
pub async fn health() -> Json<serde_json::Value> {
    // Report the build identity so captain's VERSION column is
    // populated and an operator can verify WHICH binary runs
    // (sentin8-build-info README §2). `id()` is version+git-hash;
    // `build_hash()` is the raw hash captain collapses against.
    Json(serde_json::json!({
        "status": "ok",
        "service": "serv8:secops",
        "version": sentin8::build_info::id(),
        "build": sentin8::build_info::build_hash(),
    }))
}

/// The body for ingesting a signal.
#[derive(Debug, Deserialize, ToSchema)]
pub struct SignalBody {
    /// The detection rule that fired.
    pub rule_ref: Option<String>,
    /// The reported severity.
    pub severity: Option<String>,
    /// The signal payload.
    pub payload: serde_json::Value,
    /// Groups several signals into one candidate.
    pub correlation_key: Option<Uuid>,
}

/// Ingest a SIEM or EDR signal.
///
/// The source is stamped from the authenticated client, never from the payload: a
/// signal that names its own source could impersonate another system.
#[utoipa::path(post, path = "/v1/signals", tag = "signals",
    request_body = SignalBody,
    responses((status = 201, description = "Ingested")),
    security(("serv8:secops:signal:write" = [])))]
pub async fn ingest_signal(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SignalBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:secops:signal:write"),
    )
    .await?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;
    let id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO secops.siem_signals
             (env_id, source, rule_ref, severity, payload, correlation_key)
           VALUES ($1, $2, $3, $4, $5, $6) RETURNING id"#,
    )
    .bind(env_id)
    .bind(a.effective_subject())
    .bind(&req.rule_ref)
    .bind(&req.severity)
    .bind(&req.payload)
    .bind(req.correlation_key)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({ "id": id }))))
}

/// A security case as the API exposes it.
#[derive(Debug, Serialize, ToSchema)]
pub struct CaseView {
    /// The case.
    pub id: Uuid,
    /// Its summary.
    pub title: String,
    /// Where it is.
    pub state: String,
    /// What it turned out to be, once concluded.
    pub verdict: Option<String>,
    /// How bad it is.
    pub severity: String,
    /// The accountable analyst.
    pub analyst_sub: Option<String>,
}

/// List security cases.
#[utoipa::path(get, path = "/v1/security-incidents", tag = "cases",
    responses((status = 200, description = "Cases")),
    security(("serv8:secops:incident:read" = [])))]
pub async fn list_cases(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<CaseView>>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:secops:incident:read"),
    )
    .await?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;
    let rows = sqlx::query_as::<_, (Uuid, String, String, Option<String>, String, Option<String>)>(
        r#"SELECT id, title, state, verdict, severity, analyst_sub
           FROM secops.security_incidents WHERE env_id = $1 ORDER BY created_at DESC"#,
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, title, state, verdict, severity, analyst_sub)| CaseView {
                    id,
                    title,
                    state,
                    verdict,
                    severity,
                    analyst_sub,
                },
            )
            .collect(),
    ))
}

/// The body for opening a case from a signal.
#[derive(Debug, Deserialize, ToSchema)]
pub struct OpenCaseBody {
    /// A summary.
    pub title: String,
    /// How bad it looks.
    pub severity: String,
    /// The category.
    pub category: Option<String>,
    /// Where the evidence lives.
    pub evidence_ref: Option<String>,
}

/// Open a suspected case.
///
/// A suspected case is not a confirmed one: confirmation requires a human
/// analyst, and this endpoint never sets a verdict.
#[utoipa::path(post, path = "/v1/security-incidents", tag = "cases",
    request_body = OpenCaseBody,
    responses(
        (status = 201, description = "Opened, suspected"),
        (status = 400, description = "Unknown severity"),
    ),
    security(("serv8:secops:incident:create" = [])))]
pub async fn open_case(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<OpenCaseBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:secops:incident:create"),
    )
    .await?;

    if !matches!(
        req.severity.as_str(),
        "low" | "medium" | "high" | "critical"
    ) {
        return Err((
            StatusCode::BAD_REQUEST,
            "severity must be low, medium, high or critical".to_string(),
        ));
    }

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;
    let id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO secops.security_incidents
             (env_id, title, severity, category, evidence_ref)
           VALUES ($1, $2, $3, $4, $5) RETURNING id"#,
    )
    .bind(env_id)
    .bind(&req.title)
    .bind(&req.severity)
    .bind(&req.category)
    .bind(&req.evidence_ref)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;

    // Commit before returning: the write above is the whole point of the
    // request, and an uncommitted transaction is rolled back when the
    // connection returns to the pool.
    conn.commit().await.map_err(err_db)?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "id": id, "state": "open" })),
    ))
}

/// Confirm a suspected case.
///
/// Only a human analyst confirms. The analyst's identity is the authority, and
/// the confirmation emits the event that escalates the case.
#[utoipa::path(post, path = "/v1/security-incidents/{id}/confirm", tag = "cases",
    params(("id" = Uuid, Path, description = "Case id")),
    responses(
        (status = 200, description = "Confirmed"),
        (status = 404, description = "No such open case"),
    ),
    security(("serv8:secops:incident:confirm" = [])))]
pub async fn confirm_case(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(case_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:secops:incident:confirm"),
    )
    .await?;

    let mut tx = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut tx, env_id, &a)
        .await
        .map_err(err_db)?;

    let affected = sqlx::query(
        r#"UPDATE secops.security_incidents
           SET confirmed_at = now(), analyst_sub = $3
           WHERE env_id = $1 AND id = $2 AND state = 'open' AND confirmed_at IS NULL"#,
    )
    .bind(env_id)
    .bind(case_id)
    .bind(&a.claims.sub)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?
    .rows_affected();

    if affected == 0 {
        return Err((
            StatusCode::NOT_FOUND,
            "no such unconfirmed case".to_string(),
        ));
    }

    let payload = serde_json::json!({
        "security_incident_id": case_id,
        "confirmed_by": a.claims.sub,
    });
    sentin8::bus::outbox::insert_outbox_row(
        &mut *tx,
        env_id,
        "serv8-secops",
        events::INCIDENT_CONFIRMED,
        &payload,
    )
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;

    Ok(Json(serde_json::json!({ "confirmed": true })))
}

/// The body for concluding a case.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ResolveCaseBody {
    /// `true_positive`, `false_positive`, `indeterminate`, `other` or `duplicated`.
    pub verdict: String,
    /// The case this one duplicates, required for a duplicated verdict.
    pub duplicates_case_id: Option<Uuid>,
}

/// Conclude a case with its verdict.
///
/// The state and the verdict are written in one act: a case is never resolved
/// without a verdict, and a verdict is never set before resolution.
#[utoipa::path(post, path = "/v1/security-incidents/{id}/resolve", tag = "cases",
    request_body = ResolveCaseBody,
    params(("id" = Uuid, Path, description = "Case id")),
    responses(
        (status = 200, description = "Concluded"),
        (status = 422, description = "A duplicated verdict needs the case it duplicates"),
        (status = 409, description = "The case is already concluded"),
    ),
    security(("serv8:secops:incident:confirm" = [])))]
pub async fn resolve_case(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(case_id): Path<Uuid>,
    Json(req): Json<ResolveCaseBody>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:secops:incident:confirm"),
    )
    .await?;

    let verdict = match req.verdict.as_str() {
        "true_positive" => Verdict::TruePositive,
        "false_positive" => Verdict::FalsePositive,
        "indeterminate" => Verdict::Indeterminate,
        "duplicated" => Verdict::Duplicated,
        "other" => Verdict::Other,
        other => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("unknown verdict '{other}'"),
            ))
        }
    };

    if crate::domain::verdict_needs_link(verdict) && req.duplicates_case_id.is_none() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "a duplicated verdict requires the case it duplicates".to_string(),
        ));
    }

    let state_code = if verdict == Verdict::Duplicated {
        CaseState::Duplicated
    } else {
        CaseState::Resolved
    };

    let mut tx = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut tx, env_id, &a)
        .await
        .map_err(err_db)?;

    let affected = sqlx::query(
        r#"UPDATE secops.security_incidents
           SET state = $3, verdict = $4, duplicates_case_id = $5,
               resolved_at = now(), analyst_sub = COALESCE(analyst_sub, $6)
           WHERE env_id = $1 AND id = $2 AND state = 'open'"#,
    )
    .bind(env_id)
    .bind(case_id)
    .bind(case_state_code(state_code))
    .bind(verdict_code(verdict))
    .bind(req.duplicates_case_id)
    .bind(&a.claims.sub)
    .execute(&mut *tx)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db) if db.is_check_violation() => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "the verdict and the case state must agree".to_string(),
        ),
        other => err_db(other),
    })?
    .rows_affected();

    if affected == 0 {
        return Err((
            StatusCode::CONFLICT,
            "the case is already concluded, or does not exist".to_string(),
        ));
    }

    let payload = serde_json::json!({
        "security_incident_id": case_id,
        "verdict": req.verdict,
    });
    sentin8::bus::outbox::insert_outbox_row(
        &mut *tx,
        env_id,
        "serv8-secops",
        events::INCIDENT_RESOLVED,
        &payload,
    )
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;

    Ok(Json(serde_json::json!({
        "state": case_state_code(state_code),
        "verdict": req.verdict,
    })))
}

/// The body for proposing containment.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ContainmentBody {
    /// `token_revoke`, `account_disable`, `endpoint_isolate` or `credential_rotate`.
    pub kind: String,
    /// What the action acts on.
    pub target: serde_json::Value,
}

/// Propose a containment action.
///
/// The action is proposed, never applied. Execution requires an approval, and
/// there is no severity or category that changes that.
#[utoipa::path(post, path = "/v1/security-incidents/{id}/containment", tag = "containment",
    request_body = ContainmentBody,
    params(("id", Path, description = "Case id")),
    responses(
        (status = 201, description = "Proposed"),
        (status = 400, description = "Unknown containment kind"),
        (status = 409, description = "An action is already in flight for this case"),
    ),
    security(("serv8:secops:containment:propose" = [])))]
pub async fn propose_containment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(case_id): Path<Uuid>,
    Json(req): Json<ContainmentBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:secops:containment:propose"),
    )
    .await?;

    if !matches!(
        req.kind.as_str(),
        "token_revoke" | "account_disable" | "endpoint_isolate" | "credential_rotate"
    ) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("unknown containment kind '{}'", req.kind),
        ));
    }

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;
    let id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO secops.containment_actions
             (env_id, incident_id, kind, target, proposed_by)
           VALUES ($1, $2, $3, $4, $5) RETURNING id"#,
    )
    .bind(env_id)
    .bind(case_id)
    .bind(&req.kind)
    .bind(&req.target)
    .bind(&a.claims.sub)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db) if db.is_unique_violation() => (
            StatusCode::CONFLICT,
            "a containment action is already in flight for this case".to_string(),
        ),
        other => err_db(other),
    })?;

    // Commit before returning: the write above is the whole point of the
    // request, and an uncommitted transaction is rolled back when the
    // connection returns to the pool.
    conn.commit().await.map_err(err_db)?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "id": id, "state": "proposed" })),
    ))
}

/// The containment actions recorded against a case.
///
/// A case view has to show what was proposed, who proposed it, who approved it
/// and what came of it - separation of duties is only auditable if the two
/// names are readable side by side.
#[utoipa::path(get, path = "/v1/security-incidents/{id}/containment", tag = "containment",
    params(("id" = Uuid, Path, description = "Case id")),
    responses((status = 200, description = "The actions on this case")),
    security(("serv8:secops:incident:read" = [])))]
pub async fn list_containment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(case_id): Path<Uuid>,
) -> Result<Json<Vec<serde_json::Value>>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:secops:incident:read"),
    )
    .await?;

    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let rows = sqlx::query_as::<_, (Uuid, String, serde_json::Value, String, Option<String>, Option<String>, Option<String>)>(
        r#"SELECT id, kind, target, state, proposed_by, approved_by, result_detail
           FROM secops.containment_actions
           WHERE env_id = $1 AND incident_id = $2
           ORDER BY created_at DESC"#,
    )
    .bind(env_id)
    .bind(case_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;

    Ok(Json(
        rows.into_iter()
            .map(
                |(id, kind, target, state, proposed_by, approved_by, result_detail)| {
                    serde_json::json!({
                        "id": id,
                        "kind": kind,
                        "target": target,
                        "state": state,
                        "proposed_by": proposed_by,
                        "approved_by": approved_by,
                        "result_detail": result_detail,
                    })
                },
            )
            .collect(),
    ))
}

/// Approve a containment action.
///
/// The approval names the analyst. Execution is a separate, recorded act.
#[utoipa::path(post, path = "/v1/containment/{id}/approve", tag = "containment",
    params(("id" = Uuid, Path, description = "Action id")),
    responses(
        (status = 200, description = "Approved"),
        (status = 404, description = "No proposed action with this id"),
    ),
    security(("serv8:secops:containment:propose" = [])))]
pub async fn approve_containment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(action_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:secops:containment:propose"),
    )
    .await?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let affected = sqlx::query(
        r#"UPDATE secops.containment_actions
           SET state = 'approved', approved_by = $3
           WHERE env_id = $1 AND id = $2 AND state = 'proposed'"#,
    )
    .bind(env_id)
    .bind(action_id)
    .bind(&a.claims.sub)
    .execute(&mut *conn)
    .await
    .map_err(|e| match e {
        // The storage-level separation-of-duties constraint is the control; a
        // violation here means the approver IS the proposer. That is a
        // deliberate refusal, not a server fault, so it is answered 403.
        sqlx::Error::Database(ref db)
            if db.constraint() == Some("containment_actions_separation_of_duties") =>
        {
            (
                StatusCode::FORBIDDEN,
                "the analyst who proposed a containment action cannot approve it; \
                 separation of duties requires a second person"
                    .to_string(),
            )
        }
        other => err_db(other),
    })?
    .rows_affected();

    if affected == 0 {
        return Err((
            StatusCode::NOT_FOUND,
            "no proposed action with this id".to_string(),
        ));
    }

    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({ "state": "approved" })))
}

/// Record the outcome of an approved containment action.
#[utoipa::path(post, path = "/v1/internal/approvals/{id}/apply", tag = "internal",
    request_body = ContainmentOutcomeBody,
    params(("id" = Uuid, Path, description = "Action id")),
    responses(
        (status = 200, description = "Recorded"),
        (status = 409, description = "The action was not approved"),
    ),
    security(("serv8:secops:internal:execute" = [])))]
pub async fn apply_containment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(action_id): Path<Uuid>,
    Json(req): Json<ContainmentOutcomeBody>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:secops:internal:execute"),
    )
    .await?;

    let mut tx = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut tx, env_id, &a)
        .await
        .map_err(err_db)?;

    let row = sqlx::query_as::<_, (String, Uuid, String, serde_json::Value)>(
        "SELECT state, incident_id, kind, target FROM secops.containment_actions WHERE env_id = $1 AND id = $2",
    )
    .bind(env_id)
    .bind(action_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?;

    let Some((action_state, case_id, kind, target)) = row else {
        return Err((
            StatusCode::NOT_FOUND,
            "no such containment action".to_string(),
        ));
    };

    if !crate::domain::may_execute(parse_containment_state(&action_state)) {
        return Err((
            StatusCode::CONFLICT,
            "the action is not approved; containment never executes without an approval"
                .to_string(),
        ));
    }

    let final_state = if req.succeeded { "applied" } else { "failed" };
    sqlx::query(
        r#"UPDATE secops.containment_actions
           SET state = $3, result_detail = $4, applied_at = now()
           WHERE env_id = $1 AND id = $2"#,
    )
    .bind(env_id)
    .bind(action_id)
    .bind(final_state)
    .bind(&req.detail)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;

    if req.succeeded {
        let payload = serde_json::json!({
            "security_incident_id": case_id,
            "containment_action_id": action_id,
            "kind": kind,
            "target": target,
        });
        sentin8::bus::outbox::insert_outbox_row(
            &mut *tx,
            env_id,
            "serv8-secops",
            events::CONTAINMENT_APPLIED,
            &payload,
        )
        .await
        .map_err(err_db)?;
    }
    tx.commit().await.map_err(err_db)?;

    Ok(Json(serde_json::json!({ "state": final_state })))
}

/// The body for recording a containment outcome.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ContainmentOutcomeBody {
    /// Whether the action succeeded.
    pub succeeded: bool,
    /// What happened.
    pub detail: String,
}

/// List the revocation ledger.
#[utoipa::path(get, path = "/v1/revocations", tag = "containment",
    responses((status = 200, description = "Revocations by identity-plane reference")),
    security(("serv8:secops:revocation:read" = [])))]
pub async fn list_revocations(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<serde_json::Value>>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:secops:revocation:read"),
    )
    .await?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;
    let rows = sqlx::query_as::<_, (Uuid, Uuid, String, String, String)>(
        "SELECT id, incident_id, subject_kind, subject_ref, auth_ref FROM secops.revocations WHERE env_id = $1",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, incident_id, subject_kind, subject_ref, auth_ref)| {
                serde_json::json!({
                    "id": id, "incident_id": incident_id,
                    "subject_kind": subject_kind, "subject_ref": subject_ref,
                    "auth_ref": auth_ref,
                })
            })
            .collect(),
    ))
}

fn case_state_code(state: CaseState) -> &'static str {
    match state {
        CaseState::Open => "open",
        CaseState::Resolved => "resolved",
        CaseState::Duplicated => "duplicated",
    }
}

fn verdict_code(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::TruePositive => "true_positive",
        Verdict::FalsePositive => "false_positive",
        Verdict::Indeterminate => "indeterminate",
        Verdict::Duplicated => "duplicated",
        Verdict::Other => "other",
    }
}

fn parse_containment_state(raw: &str) -> ContainmentState {
    match raw {
        "approved" => ContainmentState::Approved,
        "applied" => ContainmentState::Applied,
        "failed" => ContainmentState::Failed,
        _ => ContainmentState::Proposed,
    }
}
